package dbbuilder

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"server-analytic/dbbuilder/sources"
	"server-analytic/internal/detectors/detectortest"
	"server-analytic/internal/detectors/ospackages"
	"server-analytic/internal/outfs"
	"server-analytic/internal/platform"
	"server-analytic/internal/vulndb"
)

// fakeFetcher sirve fixtures por URL (sin red).
type fakeFetcher map[string][]byte

func (f fakeFetcher) Get(_ context.Context, u string) (io.ReadCloser, error) {
	b, ok := f[u]
	if !ok {
		return nil, fmt.Errorf("sin fixture para %s", u)
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func zipOf(files map[string]string) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for n, c := range files {
		w, _ := zw.Create(n)
		_, _ = w.Write([]byte(c))
	}
	_ = zw.Close()
	return b.Bytes()
}

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

const osvDebian = `{"id":"DSA-5532-1","aliases":["CVE-2023-5363"],"summary":"openssl security update",
"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
"affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.11-1~deb12u3"}]}]}],
"references":[{"url":"https://www.debian.org/security/2023/dsa-5532"}]}`

const updateinfo = `<?xml version="1.0"?><updates>
<update type="security"><id>ALAS2023-2024-001</id><severity>important</severity><title>kernel</title>
<references><reference id="CVE-2024-1" type="cve"/></references>
<pkglist><collection><package name="kernel" epoch="0" version="6.1.100" release="1.amzn2023" arch="x86_64"/></collection></pkglist></update>
<update type="bugfix"><id>ALAS2023-2024-002</id></update></updates>`

const oval = `<oval_definitions><definitions>
<definition class="patch" id="oval:com.oracle.elsa:def:20241234"><metadata><title>ELSA-2024-1234: openssl security update (IMPORTANT)</title>
<reference source="CVE" ref_id="CVE-2024-2"/><advisory><severity>IMPORTANT</severity></advisory></metadata>
<criteria><criterion comment="Oracle Linux 8 is installed"/><criterion comment="openssl is earlier than 1:1.1.1k-12.el8_9"/></criteria></definition>
</definitions></oval_definitions>`

const cvrf = `{"ProductTree":{"FullProductName":[{"ProductID":"11","Value":"Windows Server 2019"}]},
"Vulnerability":[{"CVE":"CVE-2024-38063","CVSSScoreSets":[{"BaseScore":9.8,"ProductID":["11"]}],
"Remediations":[{"Description":{"Value":"5040430"},"ProductID":["11"],"FixedBuild":"10.0.17763.6054","Type":2}]}]}`

func fixtures() fakeFetcher {
	f := fakeFetcher{}
	f[sources.OSVBaseURL+"Debian/all.zip"] = zipOf(map[string]string{"DSA-5532-1.json": osvDebian})
	f[sources.KEVURL] = []byte(`{"vulnerabilities":[{"cveID":"CVE-2023-5363"}]}`)
	f[sources.EPSSURL] = gz("#model_version:v2025\ncve,epss,percentile\nCVE-2023-5363,0.42,0.9\n")
	f[sources.EOLBase+"centos.json"] = []byte(`[{"cycle":"7","eol":"2024-06-30"},{"cycle":"6","eol":true}]`)
	f[sources.ArchURL] = []byte(`[{"name":"AVG-1","packages":["openssl"],"status":"Fixed","severity":"High","affected":"3.3.0-1","fixed":"3.3.1-1","issues":["CVE-2024-3"]}]`)
	f["https://al/mirror.list"] = []byte("https://al/repo/\n")
	f["https://al/repo/repodata/repomd.xml"] = []byte(`<repomd><data type="updateinfo"><location href="repodata/updateinfo.xml.gz"/></data></repomd>`)
	f["https://al/repo/repodata/updateinfo.xml.gz"] = gz(updateinfo)
	f["https://oval/elsa.xml"] = []byte(oval)
	f[sources.MSRCUpdatesURL] = []byte(`{"value":[{"ID":"2024-Jul","CvrfUrl":"https://msrc/2024-Jul"}]}`)
	f["https://msrc/2024-Jul"] = []byte(cvrf)
	f[sources.MalwareBazaarURL] = zipOf(map[string]string{"full_sha256.txt": "# comentario\n" + strings.Repeat("a", 64) + "\n"})
	f[sources.YaraForgeCoreURL] = zipOf(map[string]string{"packages/core/yara-rules-core.yar": `
import "pe"
rule Good_Rule { strings: $a = "malicious-marker" condition: $a }
rule Uses_PE { condition: pe.number_of_sections > 10 }
rule Bad_Regex { strings: $a = /a.*/ nocase condition: $a }
`})
	return f
}

func TestBuildImportScanEndToEnd(t *testing.T) {
	pub, priv, _ := vulndb.GenerateKey()
	b := NewBuilder()
	srcs := []sources.Source{
		sources.OSV{Ecosystems: []string{"Debian"}}, sources.KEV{}, sources.EPSS{}, sources.EOL{Products: []string{"centos"}},
		sources.Arch{}, sources.ALAS{Repos: map[string]string{"Amazon Linux:2023": "https://al/mirror.list"}},
		sources.ELSA{URL: "https://oval/elsa.xml"}, sources.MSRC{Months: 1}, sources.MalwareBazaar{}, sources.Yara{},
	}
	if err := b.Collect(context.Background(), fixtures(), srcs, func(string) {}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "test.sadb")
	m, err := b.Write(Options{Out: out, PrivateKey: priv})
	if err != nil {
		t.Fatal(err)
	}
	if m.Malware.YaraRulesLoaded != 1 || m.Malware.YaraRulesDropped != 2 || m.Malware.HashCount != 2 {
		t.Fatalf("malware: %+v", m.Malware)
	}
	if len(m.Sources) != 10 {
		t.Fatalf("fuentes: %d", len(m.Sources))
	}
	// Importar en el escáner.
	dd := t.TempDir()
	w, _ := outfs.New(dd)
	if _, err := vulndb.Import(w, dd, out, pub, "1.0.0"); err != nil {
		t.Fatal(err)
	}
	db, err := vulndb.OpenActive(dd)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	checks := []struct{ eco, name, ver string }{
		{"Amazon Linux:2023", "kernel", "6.1.90-1.amzn2023"},
		{"Oracle Linux:8", "openssl", "1:1.1.1k-9.el8_7"},
		{"Arch Linux", "openssl", "3.3.0-1"},
	}
	for _, c := range checks {
		if ms, _ := db.Match(c.eco, c.name, c.ver); len(ms) == 0 {
			t.Errorf("sin coincidencia %s %s %s", c.eco, c.name, c.ver)
		}
	}
	if ups, _ := db.WindowsMissing("windows-server-2019", 17763, 5000); len(ups) != 1 || ups[0].KB != "KB5040430" {
		t.Fatalf("windows: %+v", ups)
	}
	if st := db.EOL("centos", "7"); !st.IsEOL {
		t.Fatal("eol centos 7")
	}
	// Escaneo de paquetes del SO sobre el fixture Debian con la base construida.
	env := detectortest.Env(t, "../testdata/inventory/debian", platform.Host{}, db, nil)
	r := detectortest.Run(t, ospackages.Detector{}, env)
	if len(r.Findings) != 1 || r.Findings[0].Evidence["vuln_id"] != "DSA-5532-1" || !r.Findings[0].KnownExploited || r.Findings[0].EPSS == nil {
		t.Fatalf("hallazgos: %+v", r.Findings)
	}
	if r.Findings[0].CVSS == nil || r.Findings[0].CVSS.Score != 7.5 {
		t.Fatalf("CVSS calculado: %+v", r.Findings[0].CVSS)
	}
	_ = os.Remove(out)
}

// Spec 006: el bundle trae familias por hash, el catálogo curado y el mapa de reglas.
func TestBuildMalwareIntelRoundTrip(t *testing.T) {
	pub, priv, _ := vulndb.GenerateKey()
	b := NewBuilder()
	csv := "# \"first_seen_utc\",\"sha256_hash\",\"md5_hash\",\"sha1_hash\",\"reporter\",\"file_name\",\"file_type_guess\",\"mime_type\",\"signature\",\"clamav\",\"vtpercent\",\"imphash\",\"ssdeep\",\"tlsh\"\n" +
		"\"2026-11-21\",\"" + strings.Repeat("b", 64) + "\",\"x\",\"x\",\"r\",\"a\",\"elf\",\"m\",\"XMRig\",\"n/a\",\"n/a\",\"n/a\",\"n/a\",\"n/a\"\n" +
		"\"2026-11-21\",\"" + strings.Repeat("c", 64) + "\",\"x\",\"x\",\"r\",\"a\",\"elf\",\"m\",\"n/a\",\"n/a\",\"n/a\",\"n/a\",\"n/a\",\"n/a\"\n"
	f := fakeFetcher{
		sources.MalwareBazaarCSVURL: []byte(csv),
		sources.YaraForgeCoreURL:    []byte(`rule ELASTIC_Linux_Trojan_Mirai_abc { strings: $a = "m1r41" condition: $a }`),
	}
	if err := b.Collect(context.Background(), f, []sources.Source{sources.MalwareBazaar{}, sources.Yara{}}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "intel.sadb")
	m, err := b.Write(Options{Out: out, PrivateKey: priv})
	if err != nil {
		t.Fatal(err)
	}
	if m.Malware.FamilySource != sources.FamilySourceCSV || m.Malware.CuratedFamilies < 60 || m.Malware.RulesMapped != 1 {
		t.Fatalf("manifest.malware: %+v", m.Malware)
	}
	dd := t.TempDir()
	w, _ := outfs.New(dd)
	if _, err := vulndb.Import(w, dd, out, pub, "1.0.0"); err != nil {
		t.Fatal(err)
	}
	db, err := vulndb.OpenActive(dd)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var hb, hc [32]byte
	copy(hb[:], bytes.Repeat([]byte{0xbb}, 32))
	copy(hc[:], bytes.Repeat([]byte{0xcc}, 32))
	if fam, ok := db.FamilyOf(hb); !ok || fam.ID != "xmrig" || !fam.Curated || fam.Description == "" {
		t.Fatalf("FamilyOf(b) = %+v %v", fam, ok)
	}
	if _, ok := db.FamilyOf(hc); ok || !db.HasMalwareHash(hc) {
		t.Fatal("c: hash sin familia")
	}
	if ri, ok := db.RuleIntel("ELASTIC_Linux_Trojan_Mirai_abc"); !ok || ri.Family != "mirai" {
		t.Fatalf("RuleIntel = %+v %v", ri, ok)
	}
	if len(db.Warnings()) != 0 {
		t.Fatalf("avisos: %v", db.Warnings())
	}
}
