package cli

import (
	"os"
	"path/filepath"
	"testing"

	"server-analytic/internal/outfs"
)

// TestSwapProjectAtomic verifica el intercambio del proyecto en modo --update (spec 009,
// FR-009/SC-007): el proyecto final queda con el contenido nuevo y no quedan carpetas de
// staging ni de respaldo.
func TestSwapProjectAtomic(t *testing.T) {
	root := t.TempDir()
	w, err := outfs.New(root)
	if err != nil {
		t.Fatal(err)
	}
	final := filepath.Join(root, "host")
	staging := filepath.Join(root, ".sa-staging-host")

	// Proyecto anterior.
	if err := w.WriteFileAtomic(filepath.Join(final, "report.json"), []byte(`{"v":"old"}`)); err != nil {
		t.Fatal(err)
	}
	// Staging con el proyecto nuevo.
	if err := w.WriteFileAtomic(filepath.Join(staging, "report.json"), []byte(`{"v":"new"}`)); err != nil {
		t.Fatal(err)
	}

	if err := swapProject(w, staging, final); err != nil {
		t.Fatalf("swapProject: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(final, "report.json"))
	if err != nil {
		t.Fatalf("el proyecto final debería ser legible: %v", err)
	}
	if string(got) != `{"v":"new"}` {
		t.Fatalf("contenido final = %q, esperaba el nuevo", string(got))
	}
	if _, err := os.Stat(staging); !os.IsNotExist(err) {
		t.Errorf("no debería quedar carpeta de staging")
	}
	if _, err := os.Stat(final + ".bak"); !os.IsNotExist(err) {
		t.Errorf("no debería quedar carpeta de respaldo")
	}
}

// TestSwapProjectFirstRun: sin proyecto final previo, el staging se convierte en el proyecto.
func TestSwapProjectFirstRun(t *testing.T) {
	root := t.TempDir()
	w, err := outfs.New(root)
	if err != nil {
		t.Fatal(err)
	}
	final := filepath.Join(root, "host")
	staging := filepath.Join(root, ".sa-staging-host")
	if err := w.WriteFileAtomic(filepath.Join(staging, "report.json"), []byte(`{"v":"new"}`)); err != nil {
		t.Fatal(err)
	}
	if err := swapProject(w, staging, final); err != nil {
		t.Fatalf("swapProject (primer run): %v", err)
	}
	if _, err := os.Stat(filepath.Join(final, "report.json")); err != nil {
		t.Fatalf("el proyecto debería existir tras el primer run: %v", err)
	}
}
