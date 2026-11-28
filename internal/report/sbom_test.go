package report

import (
	"encoding/json"
	"testing"

	"server-analytic/internal/inventory"
	rs "server-analytic/pkg/reportschema"
)

func TestSBOM(t *testing.T) {
	inv := &inventory.Result{}
	var c inventory.Component
	c.Name, c.Version, c.Ecosystem, c.Source, c.PURL = "openssl", "3.0.1", "Debian:12", "os", "pkg:deb/openssl@3.0.1"
	inv.OS = append(inv.OS, c)
	b, err := SBOM(rs.Host{OSName: "Debian", HostID: "h"}, "1.0.0", inv)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m["bomFormat"] != "CycloneDX" || m["specVersion"] != "1.6" || len(m["components"].([]any)) != 1 {
		t.Fatalf("%s", b)
	}
}
