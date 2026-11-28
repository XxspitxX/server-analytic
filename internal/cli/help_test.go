package cli

import (
	"bytes"
	"strings"
	"testing"
)

// La plantilla de ayuda inserta textos traducidos con comillas: no debe romperse (antes
// entraba en pánico con "unexpected \"%\" in operand").
func TestHelpRenders(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"scan", "--help"}, {"help"}} {
		root := NewRoot()
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs(args)
		if err := root.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if !strings.Contains(out.String(), "Uso:") {
			t.Fatalf("%v: falta la ayuda: %q", args, out.String())
		}
	}
}
