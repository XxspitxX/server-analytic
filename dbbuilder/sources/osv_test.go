package sources

import (
	"encoding/json"
	"testing"

	"server-analytic/dbbuilder/data"
)

func osvRec(t *testing.T, js string) osvRecord {
	t.Helper()
	var r osvRecord
	if err := json.Unmarshal([]byte(js), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestOSVMaliciousFlag(t *testing.T) {
	s := newMem()
	AddOSVRecord(s, osvRec(t, `{"id":"MAL-2024-1","summary":"Malicious code in reqeusts (PyPI)",
"affected":[{"package":{"ecosystem":"PyPI","name":"reqeusts"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],"versions":["1.0.0"]}]}`))
	AddOSVRecord(s, osvRec(t, `{"id":"GHSA-xxxx-yyyy-zzzz","database_specific":{"malicious-packages-origins":[{"source":"ghsa-malware"}]},
"affected":[{"package":{"ecosystem":"npm","name":"evil-pkg"},"versions":["2.0.0"]}]}`))
	AddOSVRecord(s, osvRec(t, `{"id":"GHSA-aaaa-bbbb-cccc","summary":"XSS",
"affected":[{"package":{"ecosystem":"PyPI","name":"django"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"4.2.12"}]}]}]}`))
	if r := s.records["PyPI/reqeusts"][0]; !r.Malicious || r.Imitates != "requests" || len(r.Versions) != 1 {
		t.Fatalf("MAL-*: %+v", r)
	}
	if r := s.records["npm/evil-pkg"][0]; !r.Malicious {
		t.Fatalf("malicious-packages-origins: %+v", r)
	}
	if r := s.records["PyPI/django"][0]; r.Malicious || r.Imitates != "" {
		t.Fatalf("GHSA común: %+v", r)
	}
}

func TestPubInDefaultEcosystems(t *testing.T) {
	for _, e := range DefaultOSVEcosystems {
		if e == "Pub" {
			return
		}
	}
	t.Fatal("Pub debe estar en DefaultOSVEcosystems")
}

func TestImitates(t *testing.T) {
	pop := []string{"requests", "flask", "flasks", "django", "python-dateutil"}
	cases := map[string]string{
		"reqeusts":          "requests",
		"flaskz":            "", // dos candidatos igual de cercanos (flask, flasks)
		"djnago":            "django",
		"python_dateutil":   "python-dateutil",
		"django":            "", // el propio paquete es popular
		"completely-random": "",
	}
	for in, want := range cases {
		if got := Imitates(in, pop); got != want {
			t.Errorf("%s → %q, se esperaba %q", in, got, want)
		}
	}
	if got := Imitates("reqeusts", []string{"requests"}); got != "requests" {
		t.Fatalf("candidato único: %q", got)
	}
	if len(data.Popular("PyPI")) < 100 || data.Popular("Nope") != nil {
		t.Fatal("listas populares")
	}
}
