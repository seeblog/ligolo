package main

import (
	"bytes"
	"debug/buildinfo"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestStripBuildsValidScrubbedBinaries(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("filepath.Abs: %v", err)
	}
	tmpDir := t.TempDir()

	targets := []struct {
		name string
		pkg  string
	}{
		{"ligoloc.exe", "./cmd/ligoloc"},
		{"ligolos.exe", "./cmd/ligolos"},
	}

	for _, tc := range targets {
		t.Run(tc.name, func(t *testing.T) {
			binPath := filepath.Join(tmpDir, tc.name)
			buildCmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w", "-o", binPath, tc.pkg)
			buildCmd.Dir = repoRoot
			buildCmd.Env = append(os.Environ(), "GOPROXY=off")
			if out, err := buildCmd.CombinedOutput(); err != nil {
				t.Fatalf("go build %s failed: %v\n%s", tc.pkg, err, out)
			}

			// Pre-check: buildinfo is readable before stripping.
			if _, err := buildinfo.ReadFile(binPath); err != nil {
				t.Fatalf("expected readable buildinfo before strip: %v", err)
			}

			if err := strip(binPath); err != nil {
				t.Fatalf("strip(%s): %v", binPath, err)
			}

			// 1. Buildinfo must no longer be readable.
			if bi, err := buildinfo.ReadFile(binPath); err == nil {
				t.Fatalf("expected buildinfo to be unreadable after strip, got %+v", bi)
			}

			// 2. Module path / package token must be completely scrubbed with no NUL corruption.
			raw, err := os.ReadFile(binPath)
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			for _, forbidden := range []string{"github.com/vertexnet/relaykit", "relaykit", "\xff Go buildinf:"} {
				if bytes.Contains(raw, []byte(forbidden)) {
					t.Fatalf("binary still contains %q after strip", forbidden)
				}
			}
			if bytes.Contains(raw, []byte("sys_core\x00.")) {
				t.Fatal("detected NUL byte injected into symbol name")
			}

			// 3. Stripped binary must still execute cleanly (-h exits 0 or 2 depending on flag).
			runCmd := exec.Command(binPath, "-h")
			out, _ := runCmd.CombinedOutput()
			if len(out) == 0 {
				t.Fatalf("stripped binary %s produced no help output", tc.name)
			}
		})
	}
}
