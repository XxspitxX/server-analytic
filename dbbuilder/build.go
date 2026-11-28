package dbbuilder

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	bolt "go.etcd.io/bbolt"

	"golang.org/x/sync/errgroup"
	"server-analytic/dbbuilder/sources"

	"server-analytic/internal/vulndb"
)

// MaxUncompressedDB limita el índice para que funcione en 32 bits (mmap).
const MaxUncompressedDB = 1 << 30

// Builder acumula los datos de todas las fuentes (implementa sources.Sink).
type Builder struct {
	mu      sync.Mutex
	pkg     map[string][]vulndb.Record
	win     map[string][]vulndb.WinUpdate
	eol     []vulndb.EOLEntry
	kev     map[string]bool
	epss    map[string]float64
	hashes  map[[32]byte]bool
	yara    []string
	dropped int
	srcs    []vulndb.Source
	failed  []string
	// Ficha del malware (spec 006).
	families   []vulndb.Family // índice 0 = sin familia
	famIndex   map[string]int
	hashFamily map[[32]byte]int
	ruleMap    map[string]vulndb.RuleIntel
	famSource  string
	malPkgs    map[string]int
	malSet     map[string]bool
}

// NewBuilder crea un builder vacío.
func NewBuilder() *Builder {
	return &Builder{pkg: map[string][]vulndb.Record{}, win: map[string][]vulndb.WinUpdate{}, kev: map[string]bool{}, epss: map[string]float64{}, hashes: map[[32]byte]bool{},
		families: []vulndb.Family{{}}, famIndex: map[string]int{}, hashFamily: map[[32]byte]int{}, ruleMap: map[string]vulndb.RuleIntel{}, malPkgs: map[string]int{}}
}

// familyIndexLocked devuelve el índice de la familia, agregándola si no existe. Una
// familia curada reemplaza a una no curada con el mismo id.
func (b *Builder) familyIndexLocked(f vulndb.Family) int {
	if i, ok := b.famIndex[f.ID]; ok {
		if f.Curated && !b.families[i].Curated {
			b.families[i] = f
		}
		return i
	}
	if len(b.families) >= 0xFFFF {
		return 0
	}
	b.families = append(b.families, f)
	b.famIndex[f.ID] = len(b.families) - 1
	return len(b.families) - 1
}

// AddFamily agrega una familia (catálogo curado) a families.json.
func (b *Builder) AddFamily(f vulndb.Family) {
	if f.ID == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.familyIndexLocked(f)
}

// AddMalwareHashFamily agrega un hash con su familia.
func (b *Builder) AddMalwareHashFamily(h [32]byte, f vulndb.Family) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.hashes[h] = true
	if f.ID != "" && f.Validate() {
		b.hashFamily[h] = b.familyIndexLocked(f)
	}
}

// AddRuleIntel registra la familia o el tipo de una regla YARA.
func (b *Builder) AddRuleIntel(name string, ri vulndb.RuleIntel) {
	b.mu.Lock()
	b.ruleMap[name] = ri
	b.mu.Unlock()
}

// SetFamilySource fija manifest.malware.family_source.
func (b *Builder) SetFamilySource(src string) { b.mu.Lock(); b.famSource = src; b.mu.Unlock() }

func (b *Builder) AddRecord(eco, name string, r vulndb.Record) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := string(vulndb.PkgKey(eco, name))
	b.pkg[k] = append(b.pkg[k], r)
	if r.Malicious {
		if b.malSet == nil {
			b.malSet = map[string]bool{}
		}
		if !b.malSet[k] {
			b.malSet[k] = true
			b.malPkgs[eco]++
		}
	}
}
func (b *Builder) AddWindows(product string, build int, u vulndb.WinUpdate) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := string(vulndb.WinKey(product, build))
	b.win[k] = append(b.win[k], u)
}
func (b *Builder) AddEOL(e vulndb.EOLEntry) { b.mu.Lock(); b.eol = append(b.eol, e); b.mu.Unlock() }
func (b *Builder) AddKEV(c string)          { b.mu.Lock(); b.kev[c] = true; b.mu.Unlock() }
func (b *Builder) SetEPSS(c string, v float64) {
	b.mu.Lock()
	b.epss[c] = v
	b.mu.Unlock()
}
func (b *Builder) AddMalwareHash(h [32]byte) { b.mu.Lock(); b.hashes[h] = true; b.mu.Unlock() }
func (b *Builder) AddYara(r string)          { b.mu.Lock(); b.yara = append(b.yara, r); b.mu.Unlock() }
func (b *Builder) DropYara(n int)            { b.mu.Lock(); b.dropped += n; b.mu.Unlock() }
func (b *Builder) AddSource(s vulndb.Source) { b.mu.Lock(); b.srcs = append(b.srcs, s); b.mu.Unlock() }

// Collect ejecuta las fuentes en modo estricto (la primera falla aborta).
func (b *Builder) Collect(ctx context.Context, f sources.Fetcher, srcs []sources.Source, log func(string)) error {
	return b.CollectWith(ctx, f, srcs, log, true)
}

// Failed devuelve las fuentes que fallaron en el último CollectWith no estricto.
func (b *Builder) Failed() []string { return b.failed }

// CollectWith ejecuta las fuentes; con strict=false, una fuente que falla se informa y se
// omite (la base se construye con las demás).
func (b *Builder) CollectWith(ctx context.Context, f sources.Fetcher, srcs []sources.Source, log func(string), strict bool) error {
	// Las fuentes son independientes: se descargan en paralelo con concurrencia acotada. El
	// Builder (Sink) ya es seguro para concurrencia (mutex en cada Add*). Baja el tiempo de pared
	// de la SUMA de las fuentes a ≈ la fuente más lenta. 'logMu' serializa el log y b.failed.
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(sourceConcurrency)
	var logMu sync.Mutex
	logf := func(msg string) { logMu.Lock(); log(msg); logMu.Unlock() }
	for _, s := range srcs {
		s := s
		g.Go(func() error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			t := time.Now()
			logf(fmt.Sprintf("descargando %s…", s.Name()))
			if err := s.Fetch(ctx, f, b); err != nil {
				if strict {
					return fmt.Errorf("%s: %w", s.Name(), err)
				}
				logMu.Lock()
				log(fmt.Sprintf("  AVISO: %s falló y se omite: %v", s.Name(), err))
				b.failed = append(b.failed, s.Name())
				logMu.Unlock()
				return nil
			}
			logf(fmt.Sprintf("  %s listo en %s", s.Name(), time.Since(t).Round(time.Second)))
			return nil
		})
	}
	return g.Wait()
}

// sourceConcurrency acota cuántas fuentes se descargan a la vez (hosts distintos; cortés).
const sourceConcurrency = 5

// Options del paquete.
type Options struct {
	Out            string
	PrivateKey     string // contenido del archivo .key minisign
	MinToolVersion string
	GeneratedAt    time.Time
	TmpDir         string
}

// Write construye el índice, comprime, firma y escribe el .sadb.
func (b *Builder) Write(o Options) (*vulndb.Manifest, error) {
	tmp, err := os.MkdirTemp(o.TmpDir, "sadb-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	boltPath := filepath.Join(tmp, "vulns.bbolt")
	db, err := bolt.Open(boltPath, 0o600, &bolt.Options{NoSync: true})
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(b.pkg))
	for k := range b.pkg {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// Metadatos de cada vulnerabilidad una sola vez (bucket "vuln"); en "pkg" solo id+rangos.
	meta := map[string]vulndb.Record{}
	slim := map[string][]vulndb.Record{}
	for _, k := range keys {
		for _, r := range dedupe(b.pkg[k]) {
			if _, ok := meta[r.ID]; !ok {
				meta[r.ID] = vulndb.Record{ID: r.ID, Aliases: r.Aliases, Summary: r.Summary, Severity: r.Severity, CVSS: r.CVSS, Refs: r.Refs}
			}
			slim[k] = append(slim[k], vulndb.Record{ID: r.ID, Ranges: r.Ranges, Versions: r.Versions, Fixed: lastN(r.Fixed, 1), Malicious: r.Malicious, Imitates: r.Imitates})
		}
	}
	b.pkg = nil // liberar memoria
	stats := map[string]int{}
	putAll := func(bucket []byte, kv func(put func(k, v []byte) error) error) error {
		return db.Update(func(tx *bolt.Tx) error {
			bk, err := tx.CreateBucketIfNotExists(bucket)
			if err != nil {
				return err
			}
			bk.FillPercent = 1.0
			return kv(bk.Put)
		})
	}
	if err = putAll(vulndb.BucketPkg, func(put func(k, v []byte) error) error {
		for _, k := range keys {
			v, _ := json.Marshal(slim[k])
			if err := put([]byte(k), v); err != nil {
				return err
			}
			stats[strings.SplitN(k, "\x00", 2)[0]]++
		}
		return nil
	}); err == nil {
		err = putAll(vulndb.BucketVuln, func(put func(k, v []byte) error) error {
			ids := make([]string, 0, len(meta))
			for id := range meta {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				v, _ := json.Marshal(meta[id])
				if err := put([]byte(id), v); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err == nil {
		err = db.Update(func(tx *bolt.Tx) error {
			wb, _ := tx.CreateBucketIfNotExists(vulndb.BucketWin)
			mb, _ := tx.CreateBucketIfNotExists(vulndb.BucketMeta)
			for k, ups := range b.win {
				v, _ := json.Marshal(ups)
				if err := wb.Put([]byte(k), v); err != nil {
					return err
				}
			}
			sv, _ := json.Marshal(stats)
			return mb.Put([]byte("stats"), sv)
		})
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	// Compactar: elimina páginas libres del crecimiento del archivo.
	compactPath := filepath.Join(tmp, "vulns.compact.bbolt")
	dst, err := bolt.Open(compactPath, 0o600, &bolt.Options{NoSync: true})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	err = bolt.Compact(dst, db, 64<<20)
	_ = db.Close() // origen: solo lectura a partir de aquí
	// El destino es lo que se publica: un error al cerrar significa una base incompleta.
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	raw := map[string][]byte{}
	if raw["vulns.bbolt"], err = os.ReadFile(compactPath); err != nil {
		return nil, err
	}
	if len(raw["vulns.bbolt"]) > MaxUncompressedDB {
		return nil, fmt.Errorf("el índice ocupa %d MB (> 1 GB): reduzca ecosistemas para soportar sistemas de 32 bits", len(raw["vulns.bbolt"])>>20)
	}
	kev := make([]string, 0, len(b.kev))
	for k := range b.kev {
		kev = append(kev, k)
	}
	sort.Strings(kev)
	raw["kev.json"], _ = json.Marshal(kev)
	raw["epss.json"], _ = json.Marshal(b.epss)
	eol := b.eol
	if eol == nil {
		eol = []vulndb.EOLEntry{}
	}
	raw["eol.json"], _ = json.Marshal(eol)
	hs := make([][32]byte, 0, len(b.hashes))
	for h := range b.hashes {
		hs = append(hs, h)
	}
	sort.Slice(hs, func(i, j int) bool { return bytes.Compare(hs[i][:], hs[j][:]) < 0 })
	var hb []byte
	for _, h := range hs {
		hb = append(hb, h[:]...)
	}
	raw["malware/hashes.bin"] = hb
	raw["malware/rules.yar"] = []byte(strings.Join(b.yara, "\n\n"))
	curated := 0
	if len(b.families) > 1 {
		hi := make([]byte, len(hs)*2)
		for i, h := range hs {
			if idx, ok := b.hashFamily[h]; ok {
				binary.LittleEndian.PutUint16(hi[i*2:], uint16(idx)) // #nosec G115 -- idx < 0xFFFF (familyIndexLocked)
			}
		}
		raw[vulndb.FileMalwareHashInfo] = hi
		raw[vulndb.FileMalwareFamilies], _ = json.Marshal(b.families)
		for _, f := range b.families[1:] {
			if f.Curated {
				curated++
			}
		}
	}
	if len(b.ruleMap) > 0 {
		raw[vulndb.FileMalwareRuleMap], _ = json.Marshal(b.ruleMap)
	}

	enc, _ := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedBetterCompression))
	defer func() { _ = enc.Close() }() // solo se usa EncodeAll: Close libera recursos
	files := map[string][]byte{}
	names := make([]string, 0, len(raw))
	for n := range raw {
		names = append(names, n)
	}
	sort.Strings(names)
	var entries []vulndb.FileEntry
	order := []string{vulndb.FileManifest, vulndb.FileSignature}
	for _, n := range names {
		c := enc.EncodeAll(raw[n], nil)
		name := n + ".zst"
		files[name] = c
		s := sha256.Sum256(c)
		entries = append(entries, vulndb.FileEntry{Path: name, SHA256: hex.EncodeToString(s[:]), Size: int64(len(c))})
		order = append(order, name)
	}
	gen := o.GeneratedAt
	if gen.IsZero() {
		gen = time.Now().UTC()
	}
	minTool := o.MinToolVersion
	if minTool == "" {
		minTool = "1.0.0"
	}
	man := vulndb.Manifest{
		FormatVersion: vulndb.FormatVersionMax, DBVersion: gen.Format("20060102") + "." + gen.Format("1504"),
		GeneratedAt: gen.Format(time.RFC3339), MinToolVersion: minTool, Sources: b.srcs, Files: entries,
		Malware: vulndb.MalwareInfo{HashCount: len(hs), YaraRulesLoaded: len(b.yara), YaraRulesDropped: b.dropped, Sources: malwareSources(b.srcs),
			FamilySource: b.famSource, Families: len(b.families) - 1, CuratedFamilies: curated, RulesMapped: len(b.ruleMap), MaliciousPackages: b.malPkgs},
	}
	if man.Sources == nil {
		man.Sources = []vulndb.Source{}
	}
	mb, _ := json.MarshalIndent(man, "", "  ")
	sig, err := vulndb.Sign(o.PrivateKey, mb, "server-analytic vulndb "+man.DBVersion)
	if err != nil {
		return nil, err
	}
	files[vulndb.FileManifest] = mb
	files[vulndb.FileSignature] = sig
	var buf bytes.Buffer
	if err := vulndb.WriteBundle(&buf, files, order); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(o.Out), 0o755); err != nil { // #nosec G301 -- carpeta de salida de un artefacto público
		return nil, err
	}
	if err := os.WriteFile(o.Out, buf.Bytes(), 0o644); err != nil { // #nosec G306 -- la base firmada es pública: se distribuye a los servidores
		return nil, err
	}
	return &man, nil
}

func dedupe(rs []vulndb.Record) []vulndb.Record {
	seen := map[string]int{}
	var out []vulndb.Record
	for _, r := range rs {
		if i, ok := seen[r.ID]; ok {
			out[i].Ranges = append(out[i].Ranges, r.Ranges...)
			continue
		}
		seen[r.ID] = len(out)
		out = append(out, r)
	}
	return out
}

func lastN(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func malwareSources(srcs []vulndb.Source) []string {
	var out []string
	for _, s := range srcs {
		if strings.Contains(s.Name, "malware") || strings.Contains(s.Name, "yara") {
			out = append(out, s.Name)
		}
	}
	return out
}
