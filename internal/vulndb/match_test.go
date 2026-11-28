package vulndb_test

import (
	"crypto/sha256"
	"testing"
	"time"

	"server-analytic/internal/vulndb"
	"server-analytic/internal/vulndb/vulndbtest"
	rs "server-analytic/pkg/reportschema"
)

func spec() vulndbtest.Spec {
	return vulndbtest.Spec{
		Pkgs: []vulndbtest.Pkg{
			{Ecosystem: "Debian:12", Name: "openssl", Records: []vulndb.Record{{
				ID: "DSA-1", Aliases: []string{"CVE-2024-0001"}, CVSS: &rs.CVSS{Version: "3.1", Score: 9.8},
				Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: "3.0.15-1~deb12u1"}}}},
			}}},
			{Ecosystem: "Red Hat", Name: "sudo", Records: []vulndb.Record{{
				ID: "RHSA-1", Severity: "high",
				Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: "0:1.9.5p2-10.el9"}}}},
			}}},
			{Ecosystem: "npm", Name: "lodash", Records: []vulndb.Record{{
				ID: "GHSA-x", Aliases: []string{"CVE-2021-23337"},
				Ranges: []vulndb.Range{{Type: "SEMVER", Events: []vulndb.Event{{Introduced: "4.0.0"}, {LastAffected: "4.17.20"}}}},
			}}},
			{Ecosystem: "PyPI", Name: "django", Records: []vulndb.Record{{ID: "PYSEC-1", Versions: []string{"3.2.0"},
				Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "3.2.0"}, {Fixed: "3.2.25"}}}}}}},
			{Ecosystem: "Ubuntu:22.04", Name: "curl", Records: []vulndb.Record{{ID: "USN-1",
				Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: "7.81.0-1ubuntu1.16"}}}}}}},
			{Ecosystem: "Amazon Linux:2023", Name: "kernel", Records: []vulndb.Record{{ID: "ALAS-1",
				Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: "6.1.100-1.amzn2023"}}}}}}},
		},
		KEV:  []string{"CVE-2024-0001"},
		EPSS: map[string]float64{"CVE-2024-0001": 0.9, "DSA-1": 0.2},
		EOL: []vulndb.EOLEntry{
			{Product: "centos", Cycle: "7", EOL: "2024-06-30"},
			{Product: "ubuntu", Cycle: "22.04", EOL: "2027-04-01"},
		},
		Win: []vulndbtest.Win{{Product: "windows-server-2019", Build: 17763, Updates: []vulndb.WinUpdate{
			{KB: "KB5040430", FixedUBR: 6054, CVEs: []string{"CVE-2024-38063"}},
			{KB: "KB5036896", FixedUBR: 5696, CVEs: []string{"CVE-2024-1"}},
		}}},
		MalwareHashes: [][32]byte{sha256.Sum256([]byte("malo"))},
		YaraRules:     "rule x { strings: $a = \"y\" condition: $a }",
	}
}

func TestMatch(t *testing.T) {
	db := vulndbtest.Open(t, spec())
	cases := []struct {
		eco, name, ver string
		hit            bool
		fixed          string
	}{
		{"Debian:12", "openssl", "3.0.11-1~deb12u2", true, "3.0.15-1~deb12u1"},
		{"Debian:12", "openssl", "3.0.15-1~deb12u1", false, ""},
		{"Debian:12", "openssl", "1:3.0.15-1", false, ""}, // epoch mayor
		{"Red Hat", "sudo", "0:1.9.5p2-9.el9", true, "0:1.9.5p2-10.el9"},
		{"npm", "lodash", "4.17.20", true, ""},
		{"npm", "lodash", "4.17.21", false, ""},
		{"npm", "lodash", "3.10.1", false, ""},
		{"PyPI", "django", "3.2.0", true, "3.2.25"},
		{"PyPI", "django", "3.2.24", true, "3.2.25"},
		{"Ubuntu:22.04:LTS", "curl", "7.81.0-1ubuntu1.15", true, "7.81.0-1ubuntu1.16"},
		{"Amazon Linux:2023", "kernel", "6.1.90-1.amzn2023", true, "6.1.100-1.amzn2023"},
		{"Debian:12", "nada", "1.0", false, ""},
	}
	for _, c := range cases {
		m, err := db.Match(c.eco, c.name, c.ver)
		if err != nil {
			t.Fatalf("%s %s: %v", c.name, c.ver, err)
		}
		if (len(m) > 0) != c.hit {
			t.Errorf("%s %s %s: hit=%v want %v", c.eco, c.name, c.ver, len(m) > 0, c.hit)
			continue
		}
		if c.hit && m[0].FixedVersion != c.fixed {
			t.Errorf("%s %s: fixed=%q want %q", c.name, c.ver, m[0].FixedVersion, c.fixed)
		}
	}
}

func TestEnrichment(t *testing.T) {
	db := vulndbtest.Open(t, spec())
	m, _ := db.Match("Debian:12", "openssl", "3.0.0-1")
	if len(m) != 1 || !m[0].KnownExploited || m[0].EPSS == nil || *m[0].EPSS != 0.9 {
		t.Fatalf("enriquecimiento: %+v", m)
	}
	if m[0].EffectiveSeverity() != rs.SeverityCritical {
		t.Fatalf("severidad por CVSS 9.8 debe ser critical: %s", m[0].EffectiveSeverity())
	}
}

func TestEOLAndWindows(t *testing.T) {
	db := vulndbtest.Open(t, spec())
	db.SetNow(func() time.Time { return time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC) })
	if st := db.EOL("centos", "7.9.2009"); !st.Known || !st.IsEOL || st.Date != "2024-06-30" {
		t.Fatalf("centos 7 debe ser EOL: %+v", st)
	}
	if st := db.EOL("ubuntu", "22.04"); !st.Known || st.IsEOL {
		t.Fatalf("ubuntu 22.04 no es EOL: %+v", st)
	}
	ups, err := db.WindowsMissing("windows-server-2019", 17763, 5700)
	if err != nil || len(ups) != 1 || ups[0].KB != "KB5040430" {
		t.Fatalf("windows missing: %+v %v", ups, err)
	}
}

func TestMalware(t *testing.T) {
	db := vulndbtest.Open(t, spec())
	if !db.HasMalwareHash(sha256.Sum256([]byte("malo"))) || db.HasMalwareHash(sha256.Sum256([]byte("bueno"))) {
		t.Fatal("búsqueda de hash incorrecta")
	}
	if len(db.MalwareRules()) == 0 || db.MalwareHashCount() != 1 {
		t.Fatal("reglas o conteo de hashes")
	}
}
