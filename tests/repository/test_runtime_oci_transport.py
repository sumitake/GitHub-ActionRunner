"""Exercise verified OCI transport without a Docker daemon or vendor program."""
import copy
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

from tests.repository.test_runtime_sbom_metadata import ROOT, rehearsal


def canonical(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


class RuntimeOCITransport(unittest.TestCase):
    def setUp(self):
        self.n = rehearsal()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def archive(self, name="fixture.oci.tar", corrupt=False, extra=False):
        blobs = {}

        def blob(data, media):
            digest = hashlib.sha256(data).hexdigest()
            blobs["blobs/sha256/" + digest] = data
            return {"digest": "sha256:" + digest, "size": len(data), "mediaType": media}

        config = blob(canonical({"architecture": "amd64", "os": "linux"}), "application/vnd.oci.image.config.v1+json")
        layer = blob(b"synthetic-layer", "application/vnd.oci.image.layer.v1.tar")
        manifest = blob(canonical({"schemaVersion": 2, "config": config, "layers": [layer]}), "application/vnd.oci.image.manifest.v1+json")
        manifest["platform"] = {"architecture": "amd64", "os": "linux"}
        files = {"oci-layout": canonical({"imageLayoutVersion": "1.0.0"}), "index.json": canonical({"schemaVersion": 2, "manifests": [manifest]}), **blobs}
        if corrupt:
            files["blobs/sha256/" + layer["digest"][7:]] = b"wrong-same-size!"
        if extra:
            files["unexpected"] = b"synthetic-input"
        path = self.root / name
        with tarfile.open(path, "w") as tf:
            for relative, data in files.items():
                info = tarfile.TarInfo(relative)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        return path, files

    def test_image_diagnostic_is_closed(self):
        self.n["set_stage"](self.n["RehearsalStage"].BUILD_IMAGES)
        self.n["image_position"] = 1
        self.n["image_phase"] = "oci-graph"
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            self.n["report_image_failure"](self.n["RehearsalError"]("OCI platform"))
            self.n["report_image_failure"](self.n["RehearsalError"]("synthetic private output"))
            self.n["image_phase"] = "synthetic private output"
            self.n["report_image_failure"](self.n["RehearsalError"]("OCI platform"))
        self.assertEqual(output.getvalue().splitlines(), [
            "rehearse-runtime: image failure ordinal=1 phase=oci-graph reason=OCI platform",
            "rehearse-runtime: image failure ordinal=1 phase=oci-graph reason=unavailable",
        ])

    @unittest.skipUnless(os.environ.get("PGHAR_NATIVE_OCI") == "1", "native Docker CI only")
    def test_native_release_oci_export(self):
        # Exercise the actual pinned exporter, rather than a handcrafted tar.
        runtime = json.loads((ROOT / "release/manifest.json").read_text())["runtime"]
        tools = runtime["tools"]
        config = self.root / "docker-config"
        plugin = config / "cli-plugins" / "docker-buildx"
        plugin.parent.mkdir(parents=True)
        home = self.root / "home"
        home.mkdir()
        log = self.root / "private.log"
        env = {**os.environ, "DOCKER_CONFIG": str(config), "HOME": str(home),
               "SOURCE_DATE_EPOCH": "1"}
        run = self.n["run"]
        builder = "pghar-oci-contract-" + str(os.getpid())
        created = False
        phase = "build-tools"
        try:
            self.n["curl_download"](tools["buildx"]["source_url"], plugin,
                                    tools["buildx"]["sha256"], env, log)
            plugin.chmod(0o500)
            run(["docker", "buildx", "create", "--name", builder, "--driver",
                 "docker-container", "--driver-opt", "image=" + tools["buildkit"]["image"]],
                cwd=self.root, env=env, log=log, timeout=120)
            created = True
            phase = "oci-export"
            context = self.root / "context"
            context.mkdir()
            (context / "Dockerfile").write_text("FROM scratch\nCOPY sample /sample\n")
            (context / "sample").write_text("synthetic-release-oci-contract\n")
            archive = self.root / "native.oci.tar"
            run(["docker", "buildx", "build", "--builder", builder, "--platform",
                 "linux/amd64", "--provenance=false", "--sbom=false", "--pull",
                 "--no-cache", "--tag", "portable-ghar/oci-contract:fixture",
                 "--output", f"type=oci,dest={archive},rewrite-timestamp=true", str(context)],
                cwd=self.root, env=env, log=log, timeout=300)
            phase = "oci-graph"
            self.n["materialize_oci_layout"](archive, self.root / "native-layout")
        except self.n["RehearsalError"] as error:
            reason = error.args[0] if len(error.args) == 1 and error.args[0] in self.n["IMAGE_REASONS"] else "unavailable"
            self.fail(f"native OCI contract failed phase={phase} reason={reason}")
        finally:
            if created:
                run(["docker", "buildx", "rm", "-f", builder],
                    cwd=self.root, env=env, log=log, timeout=180)

    def test_layout_preserves_every_verified_blob(self):
        path, expected = self.archive()
        before = path.read_bytes()
        layout = self.root / "layout"
        self.n["materialize_oci_layout"](path, layout)
        observed = {p.relative_to(layout).as_posix(): p.read_bytes() for p in layout.rglob("*") if p.is_file()}
        self.assertEqual(observed, expected)
        self.assertEqual(path.read_bytes(), before)

    def test_bad_blob_or_extra_file_is_refused(self):
        for name, kwargs in [("corrupt", {"corrupt": True}), ("extra", {"extra": True})]:
            path, _ = self.archive(name + ".tar", **kwargs)
            layout = self.root / name
            with self.subTest(name=name), self.assertRaises(self.n["RehearsalError"]):
                self.n["materialize_oci_layout"](path, layout)
            self.assertFalse(layout.exists())

    def test_existing_layout_is_preserved(self):
        path, _ = self.archive()
        layout = self.root / "layout"
        layout.mkdir()
        (layout / "sentinel").write_text("synthetic-existing")
        with self.assertRaises(self.n["RehearsalError"]):
            self.n["materialize_oci_layout"](path, layout)
        self.assertEqual((layout / "sentinel").read_text(), "synthetic-existing")

    def test_scanner_receives_layout_and_failure_is_not_swallowed(self):
        path, _ = self.archive()
        tool = self.root / "fixture-scanner"
        tool.write_text("#!" + sys.executable + "\n" + '''import pathlib,sys
a=sys.argv[1:]
assert a[0]=='image'
p=pathlib.Path(a[a.index('--input')+1])
assert p.is_dir() and (p/'index.json').is_file()
assert a[a.index('--severity')+1]=='HIGH,CRITICAL'
assert a[a.index('--scanners')+1]=='vuln,secret'
assert '--ignore-unfixed' in a
raise SystemExit(int(__import__('os').environ['FIXTURE_EXIT']))
''')
        tool.chmod(0o755)
        log = self.root / "scan.log"
        for code in [0, 31]:
            layout = self.root / ("layout-" + str(code))
            args = (str(tool), path, layout, self.root, {**os.environ, "FIXTURE_EXIT": str(code)}, log)
            if code:
                with self.assertRaises(self.n["RehearsalError"]):
                    self.n["scan_oci_image"](*args)
            else:
                self.n["scan_oci_image"](*args)
            self.assertFalse(layout.exists())

    def test_image_inputs_use_the_verified_stamped_binaries(self):
        clone = self.root / "clone"
        context = clone / "images/fixture/build"
        context.mkdir(parents=True)
        stage = self.root / "stage"
        (stage / "bin").mkdir(parents=True)
        target = context / "portable-ghar-fixture"
        target.write_bytes(b"synthetic-unstamped")
        binary = stage / "bin/portable-ghar-fixture"
        binary.write_bytes(b"synthetic-verified-identity-stamp")
        runtime = {"images": [{"name": "fixture", "context": "images/fixture"}], "binaries": [{"name": binary.name}]}
        self.n["stage_stamped_image_inputs"](clone, stage, runtime, "verified-identity-stamp")
        self.assertEqual(target.read_bytes(), binary.read_bytes())
        self.assertEqual(target.stat().st_mode & 0o777, 0o555)
        (context / "portable-ghar-unknown").write_bytes(b"synthetic-unknown")
        with self.assertRaises(self.n["RehearsalError"]):
            self.n["stage_stamped_image_inputs"](clone, stage, runtime, "verified-identity-stamp")


if __name__ == "__main__":
    unittest.main()
