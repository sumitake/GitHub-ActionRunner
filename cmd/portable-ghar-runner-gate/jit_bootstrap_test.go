package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

var bootstrapFixtures = map[string]string{
	".runner":      `{"agentId":1,"poolId":2}`,
	".credentials": `{"scheme":"Fixture","data":{}}`,
}

func bootstrapFixtureJIT(t *testing.T) []byte {
	t.Helper()
	document := map[string]string{
		".runner":                base64.StdEncoding.EncodeToString([]byte(bootstrapFixtures[".runner"])),
		".credentials":           base64.StdEncoding.EncodeToString([]byte(bootstrapFixtures[".credentials"])),
		".credentials_rsaparams": base64.StdEncoding.EncodeToString([]byte("synthetic-fixture")),
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(base64.StdEncoding.EncodeToString(raw))
}

func assertBootstrapFixture(t *testing.T, root string) {
	t.Helper()
	for name, expected := range bootstrapFixtures {
		path := filepath.Join(root, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("bootstrap fixture file %s identity differs", name)
		}
		content, err := os.ReadFile(path)
		if err != nil || string(content) != expected {
			t.Fatalf("bootstrap fixture file %s content differs", name)
		}
	}
	if _, err := os.Lstat(filepath.Join(root, ".credentials_rsaparams")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("RSA config should remain upstream-owned")
	}
}

func assertBootstrapAbsent(t *testing.T, root string) {
	t.Helper()
	for name := range bootstrapFixtures {
		if _, err := os.Lstat(filepath.Join(root, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("bootstrap fixture file %s survived cleanup", name)
		}
	}
}

func TestStageListenerJITRefusesUnexpectedExistingTargetsAndCleansPartialWrite(t *testing.T) {
	root := shortSocketRoot(t)
	diagnostics, err := prepareDiagnosticsDirectory(root, filepath.Join(root, "_diag"))
	if err != nil {
		t.Fatal(err)
	}
	// This existing entry must not be overwritten or followed. If staging
	// creates the other target first, that partial file must be removed.
	target := filepath.Join(root, ".credentials")
	if err := os.Symlink("/fixture-nonexistent", target); err != nil {
		t.Fatal(err)
	}
	if cleanup, err := stageListenerJIT(diagnostics, bootstrapFixtureJIT(t)); err == nil || cleanup != nil {
		t.Fatal("stage accepted an existing target")
	}
	if got, err := os.Readlink(target); err != nil || got != "/fixture-nonexistent" {
		t.Fatal("existing link was changed")
	}
	if _, err := os.Lstat(filepath.Join(root, ".runner")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial bootstrap file survived")
	}
}

func TestDecodeListenerBootstrapRejectsMalformedOrOpenInputs(t *testing.T) {
	runner := base64.StdEncoding.EncodeToString([]byte(bootstrapFixtures[".runner"]))
	creds := base64.StdEncoding.EncodeToString([]byte(bootstrapFixtures[".credentials"]))
	for _, raw := range []string{
		"[]",
		`{".runner":"` + runner + `"}`,
		`{".runner":"` + runner + `",".credentials":"` + creds + `","../escape":"` + creds + `"}`,
		`{".runner":"` + runner + `",".credentials":"` + creds + `",".runner":"` + runner + `"}`,
		`{".runner":"` + runner + `",".credentials":"not-base64!"}`,
		`{".runner":"bnVsbA==",".credentials":"` + creds + `"}`,
		`{".runner":"` + runner + `",".credentials":"` + creds + `"}{}`,
	} {
		encoded := []byte(base64.StdEncoding.EncodeToString([]byte(raw)))
		if config, err := decodeListenerBootstrap(encoded); err == nil || config != nil {
			t.Fatal("malformed bootstrap input was accepted")
		}
	}
}

func TestDecodeListenerBootstrapPreservesUpstreamUTF8BOM(t *testing.T) {
	withBOM := append([]byte{0xef, 0xbb, 0xbf}, []byte(bootstrapFixtures[".runner"])...)
	document := map[string]string{
		".runner":      base64.StdEncoding.EncodeToString(withBOM),
		".credentials": base64.StdEncoding.EncodeToString([]byte(bootstrapFixtures[".credentials"])),
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	config, err := decodeListenerBootstrap([]byte(base64.StdEncoding.EncodeToString(raw)))
	if err != nil || !bytes.Equal(config[".runner"], withBOM) {
		t.Fatal("upstream UTF-8 preamble not preserved")
	}
}
