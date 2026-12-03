package updater

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func TestStageProxyBridgeRequiresCompanionForPairedUpdates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "release.zip")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(file)
	if _, err := z.Create("README.md"); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := stageProxyBridge(path, dir, true); err == nil {
		t.Fatal("paired update accepted a package without its companion")
	}
	if staged, err := stageProxyBridge(path, dir, false); err != nil || staged != "" {
		t.Fatalf("legacy package: %q, %v", staged, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("unexpected staged files: %v, %v", entries, err)
	}
}
