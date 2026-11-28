package report

import (
	"fmt"
	"testing"

	"server-analytic/internal/outfs"
	rs "server-analytic/pkg/reportschema"
)

func TestHistoryRotationAndPrevious(t *testing.T) {
	dd := t.TempDir()
	w, _ := outfs.New(dd)
	for i := 0; i < 12; i++ {
		r := &rs.Report{ScanID: fmt.Sprintf("scan%04d-xxxx", i), StartedAt: fmt.Sprintf("2026-11-%02dT10:00:00Z", i+1), Host: rs.Host{HostID: "h1"}}
		if i == 11 {
			r.Host.HostID = "h2"
		}
		if err := SaveHistory(w, dd, r); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(History(dd)); n != HistoryKeep {
		t.Fatalf("historial=%d", n)
	}
	if p := Previous(dd, "h1"); p == nil || p.ScanID != "scan0010-xxxx" {
		t.Fatalf("previous h1: %+v", p)
	}
	if p := Previous(dd, "nadie"); p != nil {
		t.Fatal("sin historial del host")
	}
}
