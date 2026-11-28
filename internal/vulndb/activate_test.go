package vulndb_test

import (
	"os"
	"path/filepath"
	"testing"

	"server-analytic/internal/outfs"
	"server-analytic/internal/vulndb"
	"server-analytic/internal/vulndb/vulndbtest"
)

func TestImportAtomic(t *testing.T) {
	dd := t.TempDir()
	w, _ := outfs.New(dd)
	good1, pub1 := vulndbtest.Build(t, vulndbtest.Spec{})
	if _, err := vulndb.Import(w, dd, good1, pub1, "1.0.0"); err != nil {
		t.Fatal(err)
	}
	active := vulndb.ActiveDir(dd)
	man1, _ := os.ReadFile(filepath.Join(active, vulndb.FileManifest))

	// Paquete alterado: falla y la activa no cambia.
	bad, pubBad := vulndbtest.Build(t, vulndbtest.Spec{Tamper: true})
	if _, err := vulndb.Import(w, dd, bad, pubBad, "1.0.0"); err == nil {
		t.Fatal("paquete alterado debe fallar")
	}
	man1b, _ := os.ReadFile(filepath.Join(active, vulndb.FileManifest))
	if string(man1) != string(man1b) {
		t.Fatal("la base activa cambió tras un import fallido")
	}

	// Segundo import válido: active → previous.
	good2, pub2 := vulndbtest.Build(t, vulndbtest.Spec{})
	if _, err := vulndb.Import(w, dd, good2, pub2, "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(vulndb.Dir(dd), "previous", vulndb.FileManifest)); err != nil {
		t.Fatal("debe existir previous tras el segundo import")
	}
	// No quedan stagings.
	ents, _ := os.ReadDir(vulndb.Dir(dd))
	for _, e := range ents {
		if len(e.Name()) > 8 && e.Name()[:9] == ".staging-" {
			t.Fatalf("staging sin limpiar: %s", e.Name())
		}
	}
	if _, err := vulndb.OpenActive(dd); err != nil {
		t.Fatal(err)
	}
}
