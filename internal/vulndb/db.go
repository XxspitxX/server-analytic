package vulndb

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	bolt "go.etcd.io/bbolt"
)

// trustedPubKey es la llave pública minisign de confianza, inyectada por ldflags
// (-X server-analytic/internal/vulndb.trustedPubKey=...).
var trustedPubKey string

// TrustedPubKey devuelve la llave pública compilada en el binario.
func TrustedPubKey() string { return trustedPubKey }

// DB es la base de vulnerabilidades activa (solo lectura).
type DB struct {
	dir      string
	bolt     *bolt.DB
	manifest Manifest
	kev      map[string]bool
	epss     map[string]float64
	eol      []EOLEntry
	hashes   []byte // SHA-256 concatenados y ordenados (32 bytes c/u)
	rules    []byte
	now      func() time.Time
	// Ficha del malware (spec 006): opcionales.
	hashInfo []byte // uint16 LE por hash, mismo orden que hashes
	families []Family
	ruleMap  map[string]RuleIntel
	warnings []string
}

// OpenActive abre la base activa del data-dir. Verifica de nuevo la firma del manifest
// contra la llave pública compilada (si existe).
func OpenActive(dataDir string) (*DB, error) { return Open(ActiveDir(dataDir)) }

// Open abre una base descomprimida en dir.
func Open(dir string) (*DB, error) {
	man, err := os.ReadFile(filepath.Join(dir, FileManifest))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoDB
		}
		return nil, err
	}
	if trustedPubKey != "" {
		sig, err := os.ReadFile(filepath.Join(dir, FileSignature))
		if err != nil {
			return nil, fmt.Errorf("%w: falta firma del manifest", ErrSignature)
		}
		if err := VerifySignature(trustedPubKey, man, sig); err != nil {
			return nil, err
		}
	}
	d := &DB{dir: dir, now: time.Now, kev: map[string]bool{}, epss: map[string]float64{}}
	if err := json.Unmarshal(man, &d.manifest); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	d.bolt, err = bolt.Open(filepath.Join(dir, FileVulns), 0o600, &bolt.Options{ReadOnly: true, Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	readJSON := func(name string, v any) {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			_ = json.Unmarshal(b, v)
		}
	}
	var kevList []string
	readJSON(FileKEV, &kevList)
	for _, id := range kevList {
		d.kev[id] = true
	}
	readJSON(FileEPSS, &d.epss)
	readJSON(FileEOL, &d.eol)
	if b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(FileMalwareHash))); err == nil && len(b)%32 == 0 {
		d.hashes = b
	}
	if b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(FileMalwareRules))); err == nil {
		d.rules = b
	}
	d.loadIntel(dir)
	return d, nil
}

// Close cierra la base.
func (d *DB) Close() error {
	if d == nil || d.bolt == nil {
		return nil
	}
	return d.bolt.Close()
}

// Manifest devuelve el manifest de la base.
func (d *DB) Manifest() Manifest { return d.manifest }

// AgeDays devuelve la antigüedad de la base en días.
func (d *DB) AgeDays() int { return d.manifest.AgeDays(d.now()) }

// Stale indica si la base tiene más de StaleAfterDays días.
func (d *DB) Stale() bool { return d.AgeDays() > StaleAfterDays }

// SetNow permite fijar el reloj (pruebas).
func (d *DB) SetNow(f func() time.Time) { d.now = f }

// MalwareRules devuelve las reglas YARA incluidas.
func (d *DB) MalwareRules() []byte { return d.rules }

// MalwareHashCount devuelve cuántos hashes de malware hay.
func (d *DB) MalwareHashCount() int { return len(d.hashes) / 32 }

// HasMalwareHash busca un SHA-256 (32 bytes) en el set ordenado.
func (d *DB) HasMalwareHash(sum [32]byte) bool {
	n := len(d.hashes) / 32
	i := sort.Search(n, func(i int) bool {
		return compare32(d.hashes[i*32:i*32+32], sum[:]) >= 0
	})
	return i < n && compare32(d.hashes[i*32:i*32+32], sum[:]) == 0
}

func compare32(a, b []byte) int {
	for i := 0; i < 32; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// records lee los registros de un paquete de un ecosistema.
func (d *DB) records(ecosystem, name string) ([]Record, error) {
	var out []Record
	err := d.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(BucketPkg)
		if b == nil {
			return nil
		}
		v := b.Get(PkgKey(ecosystem, name))
		if v == nil {
			return nil
		}
		if err := json.Unmarshal(v, &out); err != nil {
			return err
		}
		vb := tx.Bucket(BucketVuln)
		if vb == nil {
			return nil
		}
		for i := range out {
			mv := vb.Get([]byte(out[i].ID))
			if mv == nil {
				continue
			}
			var m Record
			if json.Unmarshal(mv, &m) == nil {
				if out[i].Summary == "" {
					out[i].Summary = m.Summary
				}
				if len(out[i].Aliases) == 0 {
					out[i].Aliases = m.Aliases
				}
				if out[i].Severity == "" {
					out[i].Severity = m.Severity
				}
				if out[i].CVSS == nil {
					out[i].CVSS = m.CVSS
				}
				if len(out[i].Refs) == 0 {
					out[i].Refs = m.Refs
				}
			}
		}
		return nil
	})
	return out, err
}

// PkgKey construye la clave del bucket pkg.
func PkgKey(ecosystem, name string) []byte { return []byte(ecosystem + "\x00" + name) }

// WinKey construye la clave del bucket win.
func WinKey(product string, build int) []byte {
	k := []byte(product + "\x00")
	var b [4]byte
	if build < 0 || int64(build) > 0xFFFFFFFF {
		build = 0
	}
	binary.BigEndian.PutUint32(b[:], uint32(build)) // #nosec G115 -- rango validado
	return append(k, b[:]...)
}
