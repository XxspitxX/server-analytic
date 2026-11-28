//go:build integration

package integration

import (
	"strings"
	"testing"
)

// TestScanIsReadOnly (constitución III, SC-008): un análisis completo no modifica nada fuera
// de los directorios de la herramienta.
func TestScanIsReadOnly(t *testing.T) {
	e := setup(t)
	script := `sh /sa/seed.sh && mkdir -p /tmp/sadata && sleep 1 && touch /marker && sleep 1 && ` + scanCmd +
		` ; echo CHANGED-BEGIN; find / -xdev ` +
		`\( -path /proc -o -path /sys -o -path /dev -o -path /out -o -path /tmp/sadata -o -path /sa -o -path /run \) -prune -o -newer /marker -print 2>/dev/null; echo CHANGED-END`
	_, log := run(t, e, "debian:12", script)
	i, j := strings.Index(log, "CHANGED-BEGIN"), strings.Index(log, "CHANGED-END")
	if i < 0 || j < 0 {
		t.Fatalf("salida inesperada:\n%s", tail(log, 30))
	}
	var changed []string
	for _, l := range strings.Split(log[i+len("CHANGED-BEGIN"):j], "\n") {
		if l = strings.TrimSpace(l); l != "" && l != "/" {
			changed = append(changed, l)
		}
	}
	if len(changed) > 0 {
		t.Fatalf("el análisis modificó %d rutas fuera de sus directorios:\n%s", len(changed), strings.Join(changed, "\n"))
	}
}
