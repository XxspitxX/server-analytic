package platform

import (
	"regexp"
	"testing"
)

func TestHostID(t *testing.T) {
	re := regexp.MustCompile(`^[0-9a-f]{64}$`)
	a := HostID("abc", "h")
	if !re.MatchString(a) || a != HostID("abc", "otro") {
		t.Fatalf("host id debe ser hex64 y depender solo del machine id: %s", a)
	}
	if HostID("", "h") == a || !re.MatchString(HostID("", "h")) {
		t.Fatal("fallback inválido")
	}
}
