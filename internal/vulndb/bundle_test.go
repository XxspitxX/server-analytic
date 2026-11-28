package vulndb_test

import (
	"errors"
	"testing"
	"time"

	"server-analytic/internal/outfs"
	"server-analytic/internal/vulndb"
	"server-analytic/internal/vulndb/vulndbtest"
)

func verify(t *testing.T, s vulndbtest.Spec, tool string) error {
	t.Helper()
	path, pub := vulndbtest.Build(t, s)
	dd := t.TempDir()
	w, _ := outfs.New(dd)
	_, err := vulndb.Verify(w, dd, path, pub, tool)
	return err
}

func TestAcceptanceRulesInOrder(t *testing.T) {
	cases := []struct {
		name string
		spec vulndbtest.Spec
		tool string
		want error
	}{
		{"1 firma inválida", vulndbtest.Spec{TamperManifest: true}, "1.0.0", vulndb.ErrSignature},
		{"2 formato", vulndbtest.Spec{FormatVersion: 99}, "1.0.0", vulndb.ErrFormat},
		{"3 versión herramienta", vulndbtest.Spec{MinToolVersion: "9.0.0"}, "1.0.0", vulndb.ErrToolVersion},
		{"4 hash", vulndbtest.Spec{Tamper: true}, "1.0.0", vulndb.ErrHash},
		{"5 bbolt corrupto", vulndbtest.Spec{CorruptBolt: true}, "1.0.0", vulndb.ErrCorrupt},
		{"válido", vulndbtest.Spec{}, "1.0.0", nil},
		{"versión dev siempre válida", vulndbtest.Spec{MinToolVersion: "9.0.0"}, "dev", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := verify(t, c.spec, c.tool)
			if c.want == nil && err != nil {
				t.Fatalf("inesperado: %v", err)
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("se esperaba %v, got %v", c.want, err)
			}
		})
	}
}

func TestWrongPublicKey(t *testing.T) {
	path, _ := vulndbtest.Build(t, vulndbtest.Spec{})
	other, _, _ := vulndb.GenerateKey()
	dd := t.TempDir()
	w, _ := outfs.New(dd)
	if _, err := vulndb.Verify(w, dd, path, other, "1.0.0"); !errors.Is(err, vulndb.ErrSignature) {
		t.Fatalf("llave distinta debe fallar: %v", err)
	}
	if _, err := vulndb.Verify(w, dd, path, "", "1.0.0"); !errors.Is(err, vulndb.ErrNoPubKey) {
		t.Fatalf("sin llave debe fallar con ErrNoPubKey: %v", err)
	}
}

func TestStale(t *testing.T) {
	db := vulndbtest.Open(t, vulndbtest.Spec{GeneratedAt: time.Now().Add(-8*24*time.Hour - time.Hour)})
	if db.AgeDays() != 8 || !db.Stale() {
		t.Fatalf("age=%d stale=%v", db.AgeDays(), db.Stale())
	}
	fresh := vulndbtest.Open(t, vulndbtest.Spec{})
	if fresh.Stale() {
		t.Fatal("base nueva no debe estar desactualizada")
	}
}
