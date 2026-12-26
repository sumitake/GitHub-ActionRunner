package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// stageListenerJIT prepares only the two startup config targets the official
// Listener's HostContext reads before parsing its JIT envelope. They are the
// same bytes and same ephemeral destinations the upstream JIT flow writes.
// Keep the original envelope in its exact exec environment. The synthetic
// listener's verified three-entry tree does not use these targets.
func stageListenerJIT(diagnostics diagnosticsDirectoryIdentity, jit []byte) (func(), error) {
	if err := revalidateDiagnosticsDirectory(diagnostics); err != nil {
		return nil, err
	}
	config, err := decodeListenerBootstrap(jit)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, content := range config {
			zero(content)
		}
	}()

	rootFD, rootStat, err := openRuntimeRunnerRoot(diagnostics.runnerRoot)
	if err != nil {
		return nil, err
	}
	if !sameRuntimePathIdentity(diagnostics.root, runtimeIdentityFromStat(rootStat)) {
		_ = unix.Close(rootFD)
		return nil, errors.New("runner-gate: bootstrap root identity changed")
	}
	created := make([]string, 0, 2)
	cleanup := func() {
		for _, name := range created {
			_ = unix.Unlinkat(rootFD, name, 0)
		}
		_ = unix.Close(rootFD)
	}
	for _, name := range []string{".runner", ".credentials"} {
		fd, openErr := unix.Openat(rootFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if openErr != nil {
			cleanup()
			return nil, errors.New("runner-gate: bootstrap target unavailable")
		}
		created = append(created, name)
		file := os.NewFile(uintptr(fd), name)
		if file == nil {
			_ = unix.Close(fd)
			cleanup()
			return nil, errors.New("runner-gate: bootstrap target unavailable")
		}
		stat, statErr := gateFstat(file)
		if statErr != nil || stat.Uid != rootStat.Uid || stat.Gid != rootStat.Gid ||
			stat.Dev != rootStat.Dev || stat.Nlink != 1 || uint32(stat.Mode)&unix.S_IFMT != unix.S_IFREG ||
			uint32(stat.Mode)&0o777 != 0o600 {
			_ = file.Close()
			cleanup()
			return nil, errors.New("runner-gate: bootstrap target identity invalid")
		}
		n, writeErr := file.Write(config[name])
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil || n != len(config[name]) {
			cleanup()
			return nil, errors.New("runner-gate: bootstrap target write failed")
		}
	}
	if err := revalidateDiagnosticsDirectory(diagnostics); err != nil {
		cleanup()
		return nil, err
	}
	return cleanup, nil
}

// decodeListenerBootstrap accepts only the three upstream JIT overlay names.
// Reject unknown/duplicate keys before any filesystem write; RSA is left for
// the upstream Listener, which does not need it during HostContext startup.
func decodeListenerBootstrap(jit []byte) (map[string][]byte, error) {
	failed := errors.New("runner-gate: bootstrap JIT invalid")
	if len(jit) == 0 || len(jit) > maxJITLength {
		return nil, failed
	}
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(jit)))
	defer zero(raw)
	n, err := base64.StdEncoding.Strict().Decode(raw, jit)
	if err != nil {
		return nil, failed
	}
	decoder := json.NewDecoder(bytes.NewReader(raw[:n]))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return nil, failed
	}
	config := make(map[string][]byte, 2)
	seen := make(map[string]bool, 3)
	ok := false
	defer func() {
		if !ok {
			for _, content := range config {
				zero(content)
			}
		}
	}()
	for decoder.More() {
		key, err := decoder.Token()
		name, valid := key.(string)
		if err != nil || !valid || seen[name] ||
			(name != ".runner" && name != ".credentials" && name != ".credentials_rsaparams") {
			return nil, failed
		}
		seen[name] = true
		var encoded string
		if err := decoder.Decode(&encoded); err != nil || encoded == "" {
			return nil, failed
		}
		content, err := base64.StdEncoding.Strict().DecodeString(encoded)
		encoded = ""
		if err != nil || len(content) == 0 {
			zero(content)
			return nil, failed
		}
		if name == ".credentials_rsaparams" {
			zero(content)
			continue
		}
		// File.ReadAllText accepts a UTF-8 BOM. Validate the JSON without
		// the preamble, but preserve and stage the original exact bytes.
		trimmed := bytes.TrimSpace(bytes.TrimPrefix(content, []byte{0xef, 0xbb, 0xbf}))
		if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
			zero(content)
			return nil, failed
		}
		config[name] = content
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || decoder.Decode(new(any)) != io.EOF ||
		len(config) != 2 {
		return nil, failed
	}
	ok = true
	return config, nil
}
