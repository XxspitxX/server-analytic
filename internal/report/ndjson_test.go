package report

import (
	"bufio"
	"os"
	"path/filepath"
	"testing"

	"server-analytic/internal/engine/events"
	"server-analytic/internal/outfs"
	"server-analytic/internal/schemacheck"
	rs "server-analytic/pkg/reportschema"
)

func TestNDJSON(t *testing.T) {
	dir := t.TempDir()
	w, _ := outfs.New(dir)
	p := filepath.Join(dir, "findings.ndjson")
	nw, err := NewNDJSONWriter(w, p)
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewBus()
	bus.SubscribeSync(nw.Handle)
	bus.RegisterDomains([]string{rs.DomainAccounts})
	f := mk(rs.SeverityHigh, "x")
	f.Remediation = &rs.Remediation{Steps: []rs.RemediationStep{{Order: 1, Description: "d"}}}
	f.Verification = &rs.Verification{Description: "v"}
	bus.Publish(events.Event{Type: events.ScanStarted, ScanID: "s", HostID: "h", ToolVersion: "1", Privilege: rs.PrivilegeAdmin})
	bus.Publish(events.Event{Type: events.DomainStarted, Domain: rs.DomainAccounts})
	bus.Publish(events.Event{Type: events.FindingType, Finding: &f, LiveVisible: true})
	bus.Publish(events.Event{Type: events.Progress})
	bus.Publish(events.Event{Type: events.ScanFinished, Status: rs.ScanComplete, ExitCode: 3})
	bus.Close()
	_ = nw.Close()
	fh, _ := os.Open(p)
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	n := 0
	for sc.Scan() {
		if err := schemacheck.ValidateEvent(sc.Bytes()); err != nil {
			t.Fatalf("línea %d inválida: %v\n%s", n, err, sc.Text())
		}
		n++
	}
	if n != 5 {
		t.Fatalf("líneas=%d", n)
	}
}
