package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"server-analytic/internal/outfs"
	"server-analytic/internal/ui/live"
	"server-analytic/internal/vulndb"
	"server-analytic/internal/vulndb/vulndbtest"
	rs "server-analytic/pkg/reportschema"
)

// FR-031: con una base de 8 días, se emite el aviso, el resumen lo muestra y el reporte
// marca vulndb.stale=true y age_days=8.
func TestStaleDBWarning(t *testing.T) {
	path, pub := vulndbtest.Build(t, vulndbtest.Spec{GeneratedAt: time.Now().Add(-8*24*time.Hour - time.Hour)})
	dd := t.TempDir()
	w, _ := outfs.New(dd)
	if _, err := vulndb.Import(w, dd, path, pub, "1.0.0"); err != nil {
		t.Fatal(err)
	}
	db, info, warn := openDB(dd)
	if db == nil {
		t.Fatal("la base debe abrir")
	}
	defer db.Close()
	if warn == nil || warn.Code != "vulndb_stale" || !strings.Contains(warn.Message, "8 días") {
		t.Fatalf("aviso: %+v", warn)
	}
	if !info.Stale || info.AgeDays != 8 {
		t.Fatalf("info: %+v", info)
	}
	var b bytes.Buffer
	live.PrintSummary(&b, &rs.Report{Status: rs.ScanComplete, VulnDB: info}, "")
	if !strings.Contains(b.String(), "desactualizada (8 días)") {
		t.Fatalf("resumen: %s", b.String())
	}
}

func TestMissingDB(t *testing.T) {
	db, info, warn := openDB(t.TempDir())
	if db != nil || info != nil || warn == nil || warn.Code != "vulndb_missing" {
		t.Fatalf("%v %v %+v", db, info, warn)
	}
}
