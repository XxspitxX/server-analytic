package vulndb_test

import (
	"crypto/sha256"
	"testing"

	"server-analytic/internal/vulndb"
	"server-analytic/internal/vulndb/vulndbtest"
	rs "server-analytic/pkg/reportschema"
)

func sum(s string) [32]byte { return sha256.Sum256([]byte(s)) }

func TestIntelWithFiles(t *testing.T) {
	a, b, c := sum("a"), sum("b"), sum("c")
	db := vulndbtest.Open(t, vulndbtest.Spec{
		MalwareHashes: [][32]byte{a, b, c},
		Families: []vulndb.Family{
			{ID: "xmrig", Name: "XMRig", Type: rs.MalwareMiner, Description: "Minero", Curated: true},
			{ID: "mirai", Name: "Mirai", Type: rs.MalwareBotnet},
		},
		HashFamily: map[[32]byte]int{a: 0, c: 1},
		RuleMap: map[string]vulndb.RuleIntel{
			"ELASTIC_Linux_Trojan_Mirai_abc": {Family: "mirai", Type: rs.MalwareBotnet},
			"MAL_Webshell_Generic":           {Type: rs.MalwareWebshell},
			"bad":                            {Type: "virus"},
		},
	})
	if f, ok := db.FamilyOf(a); !ok || f.ID != "xmrig" || !f.Curated {
		t.Fatalf("FamilyOf(a) = %+v %v", f, ok)
	}
	if f, ok := db.FamilyOf(c); !ok || f.ID != "mirai" {
		t.Fatalf("FamilyOf(c) = %+v %v", f, ok)
	}
	if _, ok := db.FamilyOf(b); ok {
		t.Fatal("b no tiene familia")
	}
	if _, ok := db.FamilyOf(sum("zzz")); ok {
		t.Fatal("hash desconocido no tiene familia")
	}
	if ri, ok := db.RuleIntel("ELASTIC_Linux_Trojan_Mirai_abc"); !ok || ri.Family != "mirai" {
		t.Fatalf("RuleIntel = %+v %v", ri, ok)
	}
	if _, ok := db.RuleIntel("bad"); ok {
		t.Fatal("una regla con tipo inválido se descarta")
	}
	if len(db.Families()) != 2 || len(db.Warnings()) != 0 {
		t.Fatalf("familias=%d avisos=%v", len(db.Families()), db.Warnings())
	}
	m := db.Manifest().Malware
	if m.Families != 2 || m.CuratedFamilies != 1 || m.RulesMapped != 3 {
		t.Fatalf("manifest.malware = %+v", m)
	}
}

func TestIntelWithoutFiles(t *testing.T) {
	a := sum("a")
	db := vulndbtest.Open(t, vulndbtest.Spec{MalwareHashes: [][32]byte{a}})
	if !db.HasMalwareHash(a) {
		t.Fatal("la base vieja sigue respondiendo por hash")
	}
	if _, ok := db.FamilyOf(a); ok {
		t.Fatal("sin hashinfo no hay familia")
	}
	if _, ok := db.RuleIntel("x"); ok || len(db.Families()) != 0 || len(db.Warnings()) != 0 {
		t.Fatal("sin archivos nuevos no hay datos ni avisos")
	}
}

func TestIntelWrongHashInfoSize(t *testing.T) {
	a, b := sum("a"), sum("b")
	db := vulndbtest.Open(t, vulndbtest.Spec{
		MalwareHashes: [][32]byte{a, b},
		Families:      []vulndb.Family{{ID: "xmrig", Name: "XMRig", Type: rs.MalwareMiner}},
		HashFamily:    map[[32]byte]int{a: 0},
		HashInfoRaw:   []byte{1, 0, 0}, // 3 bytes: debería ser 4
	})
	if !db.HasMalwareHash(a) {
		t.Fatal("la base no se rechaza")
	}
	if _, ok := db.FamilyOf(a); ok {
		t.Fatal("hashinfo inválido se ignora")
	}
	if w := db.Warnings(); len(w) != 1 || w[0] != vulndb.WarnMalwareIntelPartial {
		t.Fatalf("avisos = %v", w)
	}
}

func TestIntelInvalidFamily(t *testing.T) {
	a, b := sum("a"), sum("b")
	db := vulndbtest.Open(t, vulndbtest.Spec{
		MalwareHashes: [][32]byte{a, b},
		Families: []vulndb.Family{
			{ID: "Bad ID!", Name: "x", Type: rs.MalwareMiner},
			{ID: "mirai", Name: "Mirai", Type: rs.MalwareBotnet},
		},
		HashFamily: map[[32]byte]int{a: 0, b: 1},
	})
	if _, ok := db.FamilyOf(a); ok {
		t.Fatal("la familia inválida se descarta")
	}
	if f, ok := db.FamilyOf(b); !ok || f.ID != "mirai" {
		t.Fatal("las demás familias conservan su índice")
	}
	if w := db.Warnings(); len(w) != 1 || w[0] != vulndb.WarnFamilyInvalid {
		t.Fatalf("avisos = %v", w)
	}
}
