package malintel

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"server-analytic/internal/vulndb"
	"server-analytic/internal/vulndb/vulndbtest"
	rs "server-analytic/pkg/reportschema"
)

func testDB(t *testing.T, hashes ...[32]byte) *vulndb.DB {
	t.Helper()
	fam := map[[32]byte]int{}
	if len(hashes) > 0 {
		fam[hashes[0]] = 0
	}
	return vulndbtest.Open(t, vulndbtest.Spec{
		MalwareHashes: hashes,
		Families: []vulndb.Family{
			{ID: "xmrig", Name: "XMRig", Type: rs.MalwareMiner, Description: "Minero curado", Curated: true},
			{ID: "mirai", Name: "Mirai", Type: rs.MalwareBotnet},
		},
		HashFamily: fam,
		RuleMap: map[string]vulndb.RuleIntel{
			"ELASTIC_Linux_Trojan_Mirai_abc": {Family: "mirai", Type: rs.MalwareBotnet},
			"MAL_Webshell_Generic":           {Type: rs.MalwareWebshell},
		},
		GeneratedAt: time.Now().UTC(),
	})
}

func TestClassifyHashWithFamily(t *testing.T) {
	a := sha256.Sum256([]byte("a"))
	db := testDB(t, a)
	ms := Classify(db, a, nil, nil)
	if len(ms) != 1 || ms[0].Confidence != rs.ConfidenceExact || ms[0].Family != "xmrig" || ms[0].Type != rs.MalwareMiner {
		t.Fatalf("%+v", ms)
	}
	in := Intel(db, ms)
	if in.Family == nil || in.Family.Name != "XMRig" || !in.Family.Curated || in.Description != "Minero curado" {
		t.Fatalf("intel: %+v", in)
	}
	if in.TypeLabel != "Minero" || in.Verdict != rs.VerdictRemove || in.IntelSource.DBVersion == "" {
		t.Fatalf("intel: %+v", in)
	}
}

func TestClassifyHashWithoutFamily(t *testing.T) {
	a, b := sha256.Sum256([]byte("a")), sha256.Sum256([]byte("b"))
	db := testDB(t, a, b)
	ms := Classify(db, b, nil, nil)
	if len(ms) != 1 || ms[0].Family != "" || ms[0].Type != rs.MalwareUnknown {
		t.Fatalf("%+v", ms)
	}
	in := Intel(db, ms)
	if in.Family != nil || in.Description != Type(rs.MalwareUnknown).Description {
		t.Fatalf("intel: %+v", in)
	}
}

func TestClassifyYaraAndHeuristic(t *testing.T) {
	db := testDB(t)
	ms := Classify(db, [32]byte{}, []string{"ELASTIC_Linux_Trojan_Mirai_abc"}, nil)
	if len(ms) != 1 || ms[0].Confidence != rs.ConfidenceSignature || ms[0].Family != "mirai" {
		t.Fatalf("%+v", ms)
	}
	ms = Classify(db, [32]byte{}, []string{"MAL_Webshell_Generic"}, nil)
	if ms[0].Family != "" || ms[0].Type != rs.MalwareWebshell {
		t.Fatalf("%+v", ms)
	}
	ms = Classify(db, [32]byte{}, nil, []string{"reverse_shell_bash"})
	if len(ms) != 1 || ms[0].Confidence != rs.ConfidenceHeuristic || ms[0].Type != rs.MalwareBackdoor {
		t.Fatalf("%+v", ms)
	}
}

func TestClassifyOrderByConfidence(t *testing.T) {
	a := sha256.Sum256([]byte("a"))
	db := testDB(t, a)
	ms := Classify(db, a, []string{"ELASTIC_Linux_Trojan_Mirai_abc"}, []string{"cryptominer_pool"})
	if len(ms) != 3 || ms[0].Confidence != rs.ConfidenceExact || ms[1].Confidence != rs.ConfidenceSignature || ms[2].Confidence != rs.ConfidenceHeuristic {
		t.Fatalf("%+v", ms)
	}
	// La primera manda: familia xmrig (FR-005).
	if in := Intel(db, ms); in.Family == nil || in.Family.ID != "xmrig" || in.Confidence != rs.ConfidenceExact || len(in.Matches) != 3 {
		t.Fatalf("intel: %+v", in)
	}
}

func TestClassifyEICAR(t *testing.T) {
	b, _ := hex.DecodeString("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
	var e [32]byte
	copy(e[:], b)
	db := testDB(t, e)
	ms := Classify(db, e, nil, nil)
	if len(ms) != 1 || ms[0].Type != rs.MalwareTest {
		t.Fatalf("%+v", ms)
	}
	if !IsTest(ms) {
		t.Fatal("IsTest")
	}
	// Sin base: la regla interna EICAR también es tipo test.
	ms = Classify(nil, e, []string{"EICAR_Test_File"}, nil)
	if len(ms) != 1 || ms[0].Type != rs.MalwareTest || ms[0].Source != "server-analytic" {
		t.Fatalf("%+v", ms)
	}
	if in := Intel(nil, ms); in.IntelSource.DBVersion != "" || in.TypeLabel != "Archivo de prueba" {
		t.Fatalf("intel sin base: %+v", in)
	}
}
