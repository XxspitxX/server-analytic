// Package vulndbtest construye paquetes .sadb firmados para pruebas.
package vulndbtest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	bolt "go.etcd.io/bbolt"

	"server-analytic/internal/outfs"
	"server-analytic/internal/vulndb"
)

// Pkg es un registro de vulnerabilidad para un paquete. Un paquete malicioso se marca con
// Malicious (y opcionalmente Imitates): se copia a todos sus Records.
type Pkg struct {
	Ecosystem string
	Name      string
	Records   []vulndb.Record
	Malicious bool
	Imitates  string
}

// Win es una entrada del bucket de Windows.
type Win struct {
	Product string
	Build   int
	Updates []vulndb.WinUpdate
}

// Spec describe el contenido del bundle de prueba.
type Spec struct {
	Pkgs           []Pkg
	Win            []Win
	EOL            []vulndb.EOLEntry
	KEV            []string
	EPSS           map[string]float64
	MalwareHashes  [][32]byte
	YaraRules      string
	GeneratedAt    time.Time
	FormatVersion  int
	MinToolVersion string
	// Tamper altera un byte de vulns.bbolt.zst después de firmar (rompe el hash).
	Tamper bool
	// TamperManifest altera el manifest después de firmar (rompe la firma).
	TamperManifest bool
	// CorruptBolt escribe bytes basura como bbolt (hash correcto, apertura falla).
	CorruptBolt bool

	// Ficha del malware (spec 006). Families no incluye la entrada 0: se agrega sola.
	Families []vulndb.Family
	// HashFamily asocia un hash con el índice (desde 0) de su familia en Families.
	HashFamily map[[32]byte]int
	RuleMap    map[string]vulndb.RuleIntel
	// HashInfoRaw, si no es nil, reemplaza hashinfo.bin (pruebas de tamaño inválido).
	HashInfoRaw []byte
	// FamiliesRaw, si no es nil, reemplaza families.json.
	FamiliesRaw []byte
}

// Build construye un .sadb y devuelve su ruta y la llave pública.
func Build(t testing.TB, s Spec) (string, string) {
	t.Helper()
	dir := t.TempDir()
	pub, priv, err := vulndb.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	// bbolt
	boltPath := filepath.Join(dir, "vulns.bbolt")
	if s.CorruptBolt {
		if err := os.WriteFile(boltPath, bytes.Repeat([]byte("x"), 8192), 0o600); err != nil {
			t.Fatal(err)
		}
	} else {
		db, err := bolt.Open(boltPath, 0o600, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = db.Update(func(tx *bolt.Tx) error {
			pb, _ := tx.CreateBucketIfNotExists(vulndb.BucketPkg)
			wb, _ := tx.CreateBucketIfNotExists(vulndb.BucketWin)
			_, _ = tx.CreateBucketIfNotExists(vulndb.BucketMeta)
			for _, p := range s.Pkgs {
				recs := append([]vulndb.Record{}, p.Records...)
				for i := range recs {
					if p.Malicious {
						recs[i].Malicious = true
					}
					if p.Imitates != "" {
						recs[i].Imitates = p.Imitates
					}
				}
				v, _ := json.Marshal(recs)
				if err := pb.Put(vulndb.PkgKey(p.Ecosystem, p.Name), v); err != nil {
					return err
				}
			}
			for _, w := range s.Win {
				v, _ := json.Marshal(w.Updates)
				if err := wb.Put(vulndb.WinKey(w.Product, w.Build), v); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
	}
	raw := map[string][]byte{}
	raw["vulns.bbolt"], _ = os.ReadFile(boltPath)
	raw["eol.json"], _ = json.Marshal(nonNilEOL(s.EOL))
	raw["kev.json"], _ = json.Marshal(nonNilStr(s.KEV))
	epss := s.EPSS
	if epss == nil {
		epss = map[string]float64{}
	}
	raw["epss.json"], _ = json.Marshal(epss)
	hashes := append([][32]byte{}, s.MalwareHashes...)
	sort.Slice(hashes, func(i, j int) bool { return bytes.Compare(hashes[i][:], hashes[j][:]) < 0 })
	var hb []byte
	for _, h := range hashes {
		hb = append(hb, h[:]...)
	}
	raw["malware/hashes.bin"] = hb
	raw["malware/rules.yar"] = []byte(s.YaraRules)
	curated := 0
	if len(s.Families) > 0 || s.FamiliesRaw != nil {
		fams := append([]vulndb.Family{{}}, s.Families...)
		for _, f := range s.Families {
			if f.Curated {
				curated++
			}
		}
		raw[vulndb.FileMalwareFamilies], _ = json.Marshal(fams)
		if s.FamiliesRaw != nil {
			raw[vulndb.FileMalwareFamilies] = s.FamiliesRaw
		}
		hi := make([]byte, len(hashes)*2)
		for i, h := range hashes {
			if idx, ok := s.HashFamily[h]; ok {
				binary.LittleEndian.PutUint16(hi[i*2:], uint16(idx+1)) // #nosec G115 -- índices de prueba
			}
		}
		raw[vulndb.FileMalwareHashInfo] = hi
	}
	if s.HashInfoRaw != nil {
		raw[vulndb.FileMalwareHashInfo] = s.HashInfoRaw
	}
	if s.RuleMap != nil {
		raw[vulndb.FileMalwareRuleMap], _ = json.Marshal(s.RuleMap)
	}
	malPkgs := map[string]int{}
	for _, p := range s.Pkgs {
		if p.Malicious {
			malPkgs[p.Ecosystem]++
		}
	}

	enc, _ := zstd.NewWriter(nil)
	files := map[string][]byte{}
	var entries []vulndb.FileEntry
	var order []string
	names := make([]string, 0, len(raw))
	for n := range raw {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c := enc.EncodeAll(raw[n], nil)
		name := n + ".zst"
		files[name] = c
		sum := sha256.Sum256(c)
		entries = append(entries, vulndb.FileEntry{Path: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(c))})
		order = append(order, name)
	}
	gen := s.GeneratedAt
	if gen.IsZero() {
		gen = time.Now().UTC()
	}
	fv := s.FormatVersion
	if fv == 0 {
		fv = 1
	}
	man := vulndb.Manifest{
		FormatVersion: fv, DBVersion: gen.Format("20060102") + ".1", GeneratedAt: gen.Format(time.RFC3339),
		MinToolVersion: s.MinToolVersion, Files: entries,
		Sources: []vulndb.Source{{Name: "test", License: "CC0"}},
		Malware: vulndb.MalwareInfo{HashCount: len(hashes), Sources: []string{"test"},
			Families: len(s.Families), CuratedFamilies: curated, RulesMapped: len(s.RuleMap), MaliciousPackages: malPkgs},
	}
	mb, _ := json.MarshalIndent(man, "", "  ")
	sig, err := vulndb.Sign(priv, mb, "server-analytic test db")
	if err != nil {
		t.Fatal(err)
	}
	if s.TamperManifest {
		mb = append(mb, ' ')
	}
	if s.Tamper {
		c := files["vulns.bbolt.zst"]
		c[len(c)/2] ^= 0xff
	}
	files[vulndb.FileManifest] = mb
	files[vulndb.FileSignature] = sig
	order = append([]string{vulndb.FileManifest, vulndb.FileSignature}, order...)
	var buf bytes.Buffer
	if err := vulndb.WriteBundle(&buf, files, order); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "test.sadb")
	if err := os.WriteFile(out, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return out, pub
}

// Open construye un bundle, lo importa en un data-dir temporal y lo abre.
func Open(t testing.TB, s Spec) *vulndb.DB {
	t.Helper()
	path, pub := Build(t, s)
	dataDir := t.TempDir()
	w, err := outfs.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vulndb.Import(w, dataDir, path, pub, "1.0.0"); err != nil {
		t.Fatal(err)
	}
	db, err := vulndb.OpenActive(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func nonNilEOL(e []vulndb.EOLEntry) []vulndb.EOLEntry {
	if e == nil {
		return []vulndb.EOLEntry{}
	}
	return e
}

func nonNilStr(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
