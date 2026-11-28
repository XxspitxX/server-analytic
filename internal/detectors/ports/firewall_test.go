package ports

import (
	"os"
	"testing"
)

func load(t *testing.T, f string) string {
	b, err := os.ReadFile("../../../testdata/firewall/" + f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func check(t *testing.T, fw Firewall, allowed, blocked []uint32) {
	t.Helper()
	for _, p := range allowed {
		if a := fw.Allows(p); a == nil || !*a {
			t.Errorf("%s: %d debería estar permitido", fw.Source, p)
		}
	}
	for _, p := range blocked {
		if a := fw.Allows(p); a == nil || *a {
			t.Errorf("%s: %d debería estar bloqueado", fw.Source, p)
		}
	}
}

func TestFirewallParsers(t *testing.T) {
	check(t, ParseUFW(load(t, "ufw.txt")), []uint32{22, 443}, []uint32{6379, 80})
	check(t, ParseIPTables(load(t, "iptables.txt")), []uint32{22, 80, 443, 8001}, []uint32{6379, 3306})
	check(t, ParseNFT(load(t, "nft.txt")), []uint32{22, 80, 443}, []uint32{6379})
	if fw := ParseUFW("Status: inactive\n"); fw.Allows(6379) == nil || !*fw.Allows(6379) {
		t.Error("ufw inactivo: todo permitido")
	}
	if fw := ParseIPTables(":INPUT ACCEPT [0:0]\n"); !*fw.Allows(6379) {
		t.Error("iptables ACCEPT sin DROP: todo permitido")
	}
}
