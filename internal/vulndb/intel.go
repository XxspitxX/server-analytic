package vulndb

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"unicode/utf8"

	rs "server-analytic/pkg/reportschema"
)

// WarnMalwareIntelPartial indica que hashinfo.bin no coincide con hashes.bin y se ignoró.
const WarnMalwareIntelPartial = "malware_intel_partial"

// WarnFamilyInvalid indica que se descartó una familia inválida de families.json.
const WarnFamilyInvalid = "malware_family_invalid"

// MaxFamilyText es el largo máximo de los textos de una familia (data-model §1).
const MaxFamilyText = 600

// Family es una familia de malware (data-model §1). El índice 0 de families.json está
// reservado para "sin familia" (id vacío).
type Family struct {
	ID          string   `json:"id"`
	Name        string   `json:"name,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
	Type        string   `json:"type,omitempty"`
	Description string   `json:"description,omitempty"`
	Entry       string   `json:"entry,omitempty"`
	Persistence string   `json:"persistence,omitempty"`
	Risk        string   `json:"risk,omitempty"`
	Guide       string   `json:"guide,omitempty"`
	Refs        []string `json:"refs,omitempty"`
	Curated     bool     `json:"curated,omitempty"`
}

// RuleIntel es la familia o el tipo que detecta una regla YARA.
type RuleIntel struct {
	Family string `json:"family,omitempty"`
	Type   string `json:"type"`
}

var reFamilyID = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// ValidMalwareType indica si t es uno de los 10 tipos.
func ValidMalwareType(t string) bool {
	for _, x := range rs.MalwareTypes {
		if x == t {
			return true
		}
	}
	return false
}

// Validate comprueba una familia (salvo la entrada 0).
func (f Family) Validate() bool {
	if !reFamilyID.MatchString(f.ID) || !ValidMalwareType(f.Type) {
		return false
	}
	for _, s := range []string{f.Description, f.Entry, f.Persistence, f.Risk} {
		if utf8.RuneCountInString(s) > MaxFamilyText {
			return false
		}
	}
	return true
}

func (d *DB) loadIntel(dir string) {
	read := func(name string) ([]byte, bool) {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		return b, err == nil
	}
	if b, ok := read(FileMalwareHashInfo); ok {
		if len(d.hashes) > 0 && len(b) == len(d.hashes)/16 {
			d.hashInfo = b
		} else {
			d.warnings = append(d.warnings, WarnMalwareIntelPartial)
		}
	}
	if b, ok := read(FileMalwareFamilies); ok {
		var list []Family
		if json.Unmarshal(b, &list) == nil && len(list) > 0 && list[0].ID == "" {
			// Las entradas inválidas se vacían (no se corre el índice de hashinfo).
			invalid := false
			for i := 1; i < len(list); i++ {
				if !list[i].Validate() {
					list[i] = Family{}
					invalid = true
				}
			}
			if invalid {
				d.warnings = append(d.warnings, WarnFamilyInvalid)
			}
			d.families = list
		} else {
			d.warnings = append(d.warnings, WarnFamilyInvalid)
		}
	}
	if b, ok := read(FileMalwareRuleMap); ok {
		var m map[string]RuleIntel
		if json.Unmarshal(b, &m) == nil {
			for k, v := range m {
				if !ValidMalwareType(v.Type) || (v.Family != "" && !reFamilyID.MatchString(v.Family)) {
					delete(m, k)
				}
			}
			d.ruleMap = m
		}
	}
}

// hashIndex devuelve la posición del hash en el set ordenado, o -1.
func (d *DB) hashIndex(sum [32]byte) int {
	n := len(d.hashes) / 32
	i := sort.Search(n, func(i int) bool {
		return compare32(d.hashes[i*32:i*32+32], sum[:]) >= 0
	})
	if i < n && compare32(d.hashes[i*32:i*32+32], sum[:]) == 0 {
		return i
	}
	return -1
}

// FamilyOf devuelve la familia de un hash de malware conocido, si la base la trae.
func (d *DB) FamilyOf(sum [32]byte) (*Family, bool) {
	if d == nil || len(d.hashInfo) == 0 || len(d.families) == 0 {
		return nil, false
	}
	i := d.hashIndex(sum)
	if i < 0 || (i+1)*2 > len(d.hashInfo) {
		return nil, false
	}
	idx := int(binary.LittleEndian.Uint16(d.hashInfo[i*2:]))
	if idx <= 0 || idx >= len(d.families) || d.families[idx].ID == "" {
		return nil, false
	}
	f := d.families[idx]
	return &f, true
}

// FamilyByID busca una familia por id.
func (d *DB) FamilyByID(id string) (*Family, bool) {
	if d == nil || id == "" {
		return nil, false
	}
	for i := 1; i < len(d.families); i++ {
		if d.families[i].ID == id {
			f := d.families[i]
			return &f, true
		}
	}
	return nil, false
}

// RuleIntel devuelve la familia o el tipo de una regla YARA.
func (d *DB) RuleIntel(name string) (RuleIntel, bool) {
	if d == nil || d.ruleMap == nil {
		return RuleIntel{}, false
	}
	ri, ok := d.ruleMap[name]
	return ri, ok
}

// Families devuelve las familias válidas (sin la entrada 0).
func (d *DB) Families() []Family {
	if d == nil {
		return nil
	}
	var out []Family
	for i := 1; i < len(d.families); i++ {
		if d.families[i].ID != "" {
			out = append(out, d.families[i])
		}
	}
	return out
}

// Warnings devuelve los avisos de carga de la base (códigos).
func (d *DB) Warnings() []string {
	if d == nil {
		return nil
	}
	return append([]string{}, d.warnings...)
}
