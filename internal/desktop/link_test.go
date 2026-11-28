package desktop

import (
	"strings"
	"testing"
)

const host = "a3f1c2d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"

func TestParseLink(t *testing.T) {
	for _, ok := range []string{
		"server-analytic://fix/FIX-3A9C1E?host=" + host,
		"server-analytic://fix/FIX-3A9C1E/?host=" + host,
	} {
		id, h, err := ParseLink(ok)
		if err != nil || id != "FIX-3A9C1E" || h != host {
			t.Fatalf("%q debería aceptarse: %q %q %v", ok, id, h, err)
		}
	}
	bad := []string{
		"", "http://fix/FIX-3A9C1E?host=" + host, "file:///etc/passwd",
		"server-analytics://fix/FIX-3A9C1E?host=" + host,
		"server-analytic://apply/FIX-3A9C1E?host=" + host,
		"server-analytic://fix/fix-3a9c1e?host=" + host,
		"server-analytic://fix/FIX-3A9C1?host=" + host,
		"server-analytic://fix/FIX-3A9C1EE?host=" + host,
		"server-analytic://fix/FIX-3A9C1E?host=" + host[:63],
		"server-analytic://fix/FIX-3A9C1E?host=" + host + "0",
		"server-analytic://fix/FIX-3A9C1E?host=" + strings.ToUpper(host),
		"server-analytic://fix/FIX-3A9C1E?host=" + host + "&x=1",
		"server-analytic://fix/FIX-3A9C1E?host=" + host + "#a",
		"server-analytic://fix/FIX-3A9C1E;id?host=" + host,
		"server-analytic://fix/$(id)?host=" + host,
		"server-analytic://fix/FIX-3A9C1E ?host=" + host,
		"server-analytic://fix/FIX-3A9C1E%0a?host=" + host,
		"server-analytic://fix/FIX-3A9C1E?host=" + host + "\n",
		"server-analytic://fix/FIX-3A9C1E%20?host=" + host,
		"server-analytic://fix/FIX-3A9C1E",
		strings.Repeat("a", 201),
	}
	for _, b := range bad {
		if _, _, err := ParseLink(b); err == nil {
			t.Errorf("%q debería rechazarse", b)
		}
	}
}
