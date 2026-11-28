// Package rules contiene los paquetes de reglas de hardening (estilo CIS Benchmarks nivel 1)
// embebidos como YAML. Las reglas se escriben con texto propio y solo referencian el número
// de control CIS (research R5). Cada regla trae su remediación por familia de SO.
package rules

import (
	"embed"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"sync"

	"go.yaml.in/yaml/v3"

	"server-analytic/internal/remediation"
)

//go:embed packs/*.yaml
var packsFS embed.FS

// Check describe la verificación de una regla.
type Check struct {
	Type     string   `yaml:"type"` // file_regex|file_perm|sysctl|service_state|registry_value|plist_value|command_output|package_absent|package_present|mount_option
	Path     string   `yaml:"path"`
	Paths    []string `yaml:"paths"`
	Pattern  string   `yaml:"pattern"`
	Expect   string   `yaml:"expect"`  // present|absent|<valor>|enabled|disabled
	Missing  string   `yaml:"missing"` // pass|fail|skip (archivo/clave inexistente)
	MaxMode  string   `yaml:"max_mode"`
	Owner    string   `yaml:"owner"`
	Key      string   `yaml:"key"`
	Name     string   `yaml:"name"`
	Op       string   `yaml:"op"` // eq|ne|ge|le|in
	Values   []string `yaml:"values"`
	Service  string   `yaml:"service"`
	Command  string   `yaml:"command"`
	Args     []string `yaml:"args"`
	Packages []string `yaml:"packages"`
	Mount    string   `yaml:"mount"`
	Options  []string `yaml:"options"`
}

// AppliesTo limita la regla a SO/distribuciones.
type AppliesTo struct {
	OSFamily     string   `yaml:"os_family"`
	DistroFamily []string `yaml:"distro_family"`
}

// Rule es una regla de hardening.
type Rule struct {
	ID           string                                 `yaml:"id"`
	CISRef       string                                 `yaml:"cis_ref"`
	Title        string                                 `yaml:"title"`
	Severity     string                                 `yaml:"severity"`
	AppliesTo    AppliesTo                              `yaml:"applies_to"`
	Check        Check                                  `yaml:"check"`
	Risk         string                                 `yaml:"risk"`
	Remediation  map[string]remediationVariant          `yaml:"remediation"`
	Verification *struct{ Description, Command string } `yaml:"verification"`
	Pack         string                                 `yaml:"-"`
}

type remediationVariant struct {
	Steps []struct {
		Description    string `yaml:"description"`
		Command        string `yaml:"command"`
		RequiresAdmin  bool   `yaml:"requires_admin"`
		RequiresReboot bool   `yaml:"requires_reboot"`
		Notes          string `yaml:"notes"`
	} `yaml:"steps"`
}

var (
	once    sync.Once
	all     []Rule
	loadErr error
	reID    = regexp.MustCompile(`^SA-[A-Z]+-[A-Z0-9]+-[0-9]{3}$`)
)

// All devuelve todas las reglas de todos los paquetes.
func All() ([]Rule, error) {
	once.Do(func() {
		_ = fs.WalkDir(packsFS, "packs", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := packsFS.ReadFile(p)
			if err != nil {
				return err
			}
			var rs []Rule
			if err := yaml.Unmarshal(b, &rs); err != nil {
				loadErr = fmt.Errorf("%s: %w", p, err)
				return loadErr
			}
			for i := range rs {
				rs[i].Pack = p
			}
			all = append(all, rs...)
			return nil
		})
		sort.SliceStable(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	})
	return all, loadErr
}

// Templates convierte la remediación de las reglas en plantillas del motor de remediación.
func Templates() ([]remediation.Template, error) {
	rs, err := All()
	if err != nil {
		return nil, err
	}
	out := make([]remediation.Template, 0, len(rs))
	for _, r := range rs {
		b, err := yaml.Marshal(map[string]any{
			"rule_id":      r.ID,
			"risk":         r.Risk,
			"applies_to":   appliesFamilies(r),
			"verification": r.Verification,
			"variants":     variants(r),
		})
		if err != nil {
			return nil, err
		}
		var t remediation.Template
		if err := yaml.Unmarshal(b, &t); err != nil {
			return nil, fmt.Errorf("%s: %w", r.ID, err)
		}
		out = append(out, t)
	}
	return out, nil
}

func variants(r Rule) map[string]any {
	m := map[string]any{}
	for k, v := range r.Remediation {
		m[k] = v
	}
	return m
}

func appliesFamilies(r Rule) []string {
	if r.AppliesTo.OSFamily == "" {
		return nil
	}
	return []string{r.AppliesTo.OSFamily}
}

// ValidID indica si el id cumple el patrón del contrato.
func ValidID(id string) bool { return reID.MatchString(id) }

var (
	remOnce sync.Once
	remEng  *remediation.Engine
	remErr  error
)

// RemediationEngine devuelve el motor de remediación con las plantillas base más las de
// los rule packs de hardening.
func RemediationEngine() (*remediation.Engine, error) {
	remOnce.Do(func() {
		base, err := remediation.Default()
		if err != nil {
			remErr = err
			return
		}
		ts, err := Templates()
		if err != nil {
			remErr = err
			return
		}
		remEng = base.Clone()
		remErr = remEng.AddTemplates(ts)
	})
	return remEng, remErr
}
