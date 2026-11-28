package dbbuilder

import "testing"


// TestEnabledSet (spec 015, T010/FR-004/FR-009): "all"/"" habilita todas; una lista acota; una
// fuente desconocida falla.
func TestEnabledSet(t *testing.T) {
	for _, list := range []string{"", "all"} {
		en, err := enabledSet(list)
		if err != nil || len(en) != len(knownSources) {
			t.Fatalf("%q debería habilitar todas (%d): %d, %v", list, len(knownSources), len(en), err)
		}
	}
	en, err := enabledSet("osv,kev,yara")
	if err != nil {
		t.Fatal(err)
	}
	if !en["osv"] || !en["kev"] || !en["yara"] || en["malwarebazaar"] {
		t.Errorf("subset mal resuelto: %v", en)
	}
	if _, err := enabledSet("osv:Debian"); err != nil {
		t.Errorf("osv:<eco> debería valer: %v", err)
	}
	if _, err := enabledSet("nope"); err == nil {
		t.Error("una fuente desconocida debería fallar")
	}
}
