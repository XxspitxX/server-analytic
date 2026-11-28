package vulndb

import (
	"testing"

	"github.com/google/osv-scalibr/semantic"
)

// TestFirstFixedAboveMinimal (code-review #4): con varios `fixed`, devuelve la versión corregida
// MÍNIMA mayor que v, no la primera en orden de iteración.
func TestFirstFixedAboveMinimal(t *testing.T) {
	v, err := semantic.Parse("1.0.0", "npm")
	if err != nil {
		t.Fatal(err)
	}
	r := Record{Ranges: []Range{
		{Events: []Event{{Introduced: "0"}, {Fixed: "2.0.0"}}},
		{Events: []Event{{Introduced: "0"}, {Fixed: "1.5.0"}}},
	}}
	if got := firstFixedAbove(v, r, "npm"); got != "1.5.0" {
		t.Errorf("debería devolver la mínima 1.5.0, got %q", got)
	}
}
