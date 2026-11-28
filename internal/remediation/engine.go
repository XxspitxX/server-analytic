// Package remediation genera los pasos de corrección específicos por SO/distribución a
// partir de plantillas YAML embebidas (templates/*.yaml), indexadas por rule_id.
// La herramienta NUNCA ejecuta estos comandos: solo los presenta al operador.
package remediation

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/template"

	"go.yaml.in/yaml/v3"

	"server-analytic/internal/platform"
	"server-analytic/internal/safeargs"
	rs "server-analytic/pkg/reportschema"
)

//go:embed templates/*.yaml
var templatesFS embed.FS

// Vars son las variables disponibles en las plantillas.
type Vars map[string]string

type stepT struct {
	Description    string `yaml:"description"`
	Command        string `yaml:"command"`
	RequiresAdmin  bool   `yaml:"requires_admin"`
	RequiresReboot bool   `yaml:"requires_reboot"`
	Notes          string `yaml:"notes"`
	// Phase es la fase de la solución de malware (spec 006, FR-015). Opcional.
	Phase string `yaml:"phase,omitempty"`
}

type verifT struct {
	Description string `yaml:"description"`
	Command     string `yaml:"command"`
}

type variantT struct {
	Steps        []stepT `yaml:"steps"`
	Verification *verifT `yaml:"verification"`
}

// Template es la definición de remediación de una regla (rule_id) o una guía (guide:
// type/<tipo>, family/<id>, verdict/<veredicto>, spec 006). Cada plantilla tiene uno
// solo de los dos.
type Template struct {
	RuleID string `yaml:"rule_id,omitempty"`
	Guide  string `yaml:"guide,omitempty"`
	// AppliesTo limita las familias de SO a las que aplica la regla (linux, windows, darwin).
	// Vacío = todas. Lo usa la prueba de cobertura (SC-005).
	AppliesTo    []string            `yaml:"applies_to"`
	Risk         string              `yaml:"risk"`
	Verification *verifT             `yaml:"verification"`
	Variants     map[string]variantT `yaml:"variants"`
}

// Result es la remediación renderizada para un host.
type Result struct {
	Risk         string
	Remediation  *rs.Remediation
	Verification *rs.Verification
}

// Engine renderiza plantillas.
type Engine struct {
	byRule  map[string]*Template
	byGuide map[string]*Template
}

var (
	defOnce sync.Once
	defEng  *Engine
	defErr  error
)

// Default devuelve el motor con las plantillas embebidas.
func Default() (*Engine, error) {
	defOnce.Do(func() {
		var all []byte
		_ = fs.WalkDir(templatesFS, "templates", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := templatesFS.ReadFile(p)
			if err != nil {
				return err
			}
			var list []Template
			if err := yaml.Unmarshal(b, &list); err != nil {
				defErr = fmt.Errorf("%s: %w", p, err)
				return defErr
			}
			out, _ := yaml.Marshal(list)
			all = append(all, []byte("---\n")...)
			all = append(all, out...)
			return nil
		})
		if defErr != nil {
			return
		}
		defEng, defErr = NewFromYAML(all)
	})
	return defEng, defErr
}

// NewFromYAML crea un motor desde una lista YAML de plantillas.
func NewFromYAML(b []byte) (*Engine, error) {
	var list []Template
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for {
		var chunk []Template
		if err := dec.Decode(&chunk); err != nil {
			if err.Error() == "EOF" {
				break
			}
			return nil, err
		}
		list = append(list, chunk...)
	}
	e := &Engine{byRule: map[string]*Template{}, byGuide: map[string]*Template{}}
	for i := range list {
		t := &list[i]
		switch {
		case t.RuleID != "" && t.Guide != "":
			return nil, fmt.Errorf("plantilla con rule_id y guide a la vez: %s / %s", t.RuleID, t.Guide)
		case t.Guide != "":
			if _, dup := e.byGuide[t.Guide]; dup {
				return nil, fmt.Errorf("guide duplicada: %s", t.Guide)
			}
			e.byGuide[t.Guide] = t
		case t.RuleID != "":
			if _, dup := e.byRule[t.RuleID]; dup {
				return nil, fmt.Errorf("rule_id duplicado: %s", t.RuleID)
			}
			e.byRule[t.RuleID] = t
		default:
			return nil, fmt.Errorf("plantilla sin rule_id ni guide")
		}
	}
	return e, nil
}

// HasGuide indica si existe la guía embebida id (type/…, family/…, verdict/…).
func (e *Engine) HasGuide(id string) bool { _, ok := e.byGuide[id]; return ok }

// Guide devuelve la plantilla de una guía.
func (e *Engine) Guide(id string) (*Template, bool) { t, ok := e.byGuide[id]; return t, ok }

// Guides devuelve los ids de guía embebidos.
func (e *Engine) Guides() []string {
	out := make([]string, 0, len(e.byGuide))
	for k := range e.byGuide {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RenderChain renderiza la primera candidata de chain que exista para el host: cada id se
// prueba como guía y luego como rule_id. Devuelve el id usado (spec 006, FR-016).
func (e *Engine) RenderChain(chain []string, h platform.Host, vars Vars) (*Result, string, error) {
	for _, id := range chain {
		t, guide := e.byGuide[id]
		if !guide {
			var ok bool
			if t, ok = e.byRule[id]; !ok {
				continue
			}
		}
		res, err := e.renderTemplate(t, id, h, vars, guide)
		if err != nil {
			continue
		}
		return res, id, nil
	}
	return nil, "", fmt.Errorf("sin plantilla de remediación para %s", strings.Join(chain, ", "))
}

// Has indica si existe plantilla para la regla.
func (e *Engine) Has(ruleID string) bool { _, ok := e.byRule[ruleID]; return ok }

// Rules devuelve los rule_id con plantilla.
func (e *Engine) Rules() []string {
	out := make([]string, 0, len(e.byRule))
	for k := range e.byRule {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Template devuelve la plantilla de una regla.
func (e *Engine) Template(ruleID string) (*Template, bool) { t, ok := e.byRule[ruleID]; return t, ok }

// Variant devuelve la clave de variante que se usaría para un host.
func (t *Template) Variant(h platform.Host) (string, bool) {
	for _, k := range candidates(h) {
		if _, ok := t.Variants[k]; ok {
			return k, k == "generic"
		}
	}
	return "", true
}

func candidates(h platform.Host) []string {
	switch h.OSFamily {
	case "windows":
		return []string{"windows", "generic"}
	case "darwin":
		return []string{"darwin", "generic"}
	}
	return []string{h.Distro.Family, "linux", "generic"}
}

// Render genera la remediación de ruleID para el host h.
func (e *Engine) Render(ruleID string, h platform.Host, vars Vars) (*Result, error) {
	t, ok := e.byRule[ruleID]
	if !ok {
		return nil, fmt.Errorf("sin plantilla de remediación para %s", ruleID)
	}
	return e.renderTemplate(t, ruleID, h, vars, false)
}

// Notas de un paso cuyo comando no se puede mostrar (constitución III, S5).
const (
	NoteUnsafeVar = "Revisar a mano: el valor no es seguro para un comando."
	NoteEmptyVar  = "Dato no disponible: completar a mano."
)

// validated son las variables que se validan antes de interpolarlas en un comando de una
// guía. FixCommand se arma con piezas ya validadas: solo se exige que no esté vacío.
var validated = map[string]func(string) bool{
	"PID":          safeargs.PID,
	"Unit":         safeargs.Unit,
	"Location":     safeargs.Path,
	"Path":         safeargs.Path,
	"ProjectDir":   safeargs.Path,
	"Package":      safeargs.Package,
	"CleanVersion": safeargs.Version,
	"FixCommand":   func(s string) bool { return s != "" },
}

// checkCommandVars devuelve la nota a usar si alguna variable del comando no valida
// ("" si todas validan).
func checkCommandVars(cmd string, data map[string]string) string {
	note := ""
	for name, ok := range validated {
		if !strings.Contains(cmd, "{{."+name+"}}") {
			continue
		}
		v := data[name]
		if v == "" {
			if note == "" {
				note = NoteEmptyVar
			}
			continue
		}
		if !ok(v) {
			return NoteUnsafeVar
		}
	}
	return note
}

// phaseIndex devuelve la posición de la fase (las desconocidas o vacías van al final).
func phaseIndex(p string) int {
	for i, x := range rs.Phases {
		if x == p {
			return i
		}
	}
	return len(rs.Phases)
}

// SortByPhase ordena los pasos por fase (orden estable) y renumera Order, si alguno
// tiene fase.
func SortByPhase(steps []rs.RemediationStep) {
	has := false
	for _, s := range steps {
		if s.Phase != "" {
			has = true
			break
		}
	}
	if !has {
		return
	}
	sort.SliceStable(steps, func(i, j int) bool { return phaseIndex(steps[i].Phase) < phaseIndex(steps[j].Phase) })
	for i := range steps {
		steps[i].Order = i + 1
	}
}

func (e *Engine) renderTemplate(t *Template, id string, h platform.Host, vars Vars, guide bool) (*Result, error) {
	key, generic := t.Variant(h)
	if key == "" {
		return nil, fmt.Errorf("%s: sin variante para %s/%s", id, h.OSFamily, h.Distro.Family)
	}
	v := t.Variants[key]
	data := map[string]string{"PkgMgr": pkgMgr(h), "Install": installCmd(h), "Remove": removeCmd(h)}
	for k, val := range vars {
		data[k] = val
	}
	res := &Result{}
	var err error
	if res.Risk, err = render(t.Risk, data); err != nil {
		return nil, err
	}
	rem := &rs.Remediation{Generic: generic, OSFamily: h.OSFamily}
	if h.IsLinux() {
		fam := h.Distro.Family
		rem.DistroFamily = &fam
	}
	for i, s := range v.Steps {
		desc, err := render(s.Description, data)
		if err != nil {
			return nil, err
		}
		step := rs.RemediationStep{Order: i + 1, Description: desc, RequiresAdmin: s.RequiresAdmin, RequiresReboot: s.RequiresReboot, Phase: s.Phase}
		blocked := ""
		if guide && s.Command != "" {
			blocked = checkCommandVars(s.Command, data)
		}
		if s.Command != "" && blocked == "" {
			c, err := render(s.Command, data)
			if err != nil {
				return nil, err
			}
			step.Command = &c
		}
		if s.Notes != "" {
			n, _ := render(s.Notes, data)
			step.Notes = &n
		}
		if blocked != "" {
			n := blocked
			if step.Notes != nil {
				n = *step.Notes + " " + blocked
			}
			step.Notes = &n
		}
		rem.Steps = append(rem.Steps, step)
	}
	SortByPhase(rem.Steps)
	res.Remediation = rem
	vt := v.Verification
	if vt == nil {
		vt = t.Verification
	}
	if vt != nil {
		d, _ := render(vt.Description, data)
		ver := &rs.Verification{Description: d}
		if vt.Command != "" {
			c, _ := render(vt.Command, data)
			ver.Command = &c
		}
		res.Verification = ver
	}
	return res, nil
}

func render(s string, data map[string]string) (string, error) {
	if !strings.Contains(s, "{{") {
		return s, nil
	}
	tpl, err := template.New("t").Option("missingkey=zero").Parse(s)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	if err := tpl.Execute(&b, data); err != nil {
		return "", err
	}
	return strings.ReplaceAll(b.String(), "<no value>", ""), nil
}

// installCmd devuelve el comando de instalación de paquetes de la familia.
func installCmd(h platform.Host) string {
	switch h.Distro.Family {
	case "debian":
		return "apt-get install -y"
	case "rhel", "oracle", "amazon":
		return pkgMgr(h) + " install -y"
	case "suse":
		return "zypper --non-interactive install"
	case "alpine":
		return "apk add"
	case "arch":
		return "pacman -S --noconfirm"
	}
	return "<gestor-de-paquetes> install"
}

// removeCmd devuelve el comando de desinstalación de paquetes de la familia.
func removeCmd(h platform.Host) string {
	switch h.Distro.Family {
	case "debian":
		return "apt-get purge -y"
	case "rhel", "oracle", "amazon":
		return pkgMgr(h) + " remove -y"
	case "suse":
		return "zypper --non-interactive remove"
	case "alpine":
		return "apk del"
	case "arch":
		return "pacman -Rns --noconfirm"
	}
	return "<gestor-de-paquetes> remove"
}

// AddTemplates agrega plantillas (p.ej. las definidas en los rule packs de hardening).
func (e *Engine) AddTemplates(ts []Template) error {
	for i := range ts {
		t := ts[i]
		if t.Guide != "" {
			if _, dup := e.byGuide[t.Guide]; dup {
				return fmt.Errorf("guide duplicada: %s", t.Guide)
			}
			e.byGuide[t.Guide] = &t
			continue
		}
		if _, dup := e.byRule[t.RuleID]; dup {
			return fmt.Errorf("rule_id duplicado: %s", t.RuleID)
		}
		e.byRule[t.RuleID] = &t
	}
	return nil
}

// Clone devuelve una copia del motor (para agregar plantillas sin afectar al global).
func (e *Engine) Clone() *Engine {
	c := &Engine{byRule: make(map[string]*Template, len(e.byRule)), byGuide: make(map[string]*Template, len(e.byGuide))}
	for k, v := range e.byRule {
		c.byRule[k] = v
	}
	for k, v := range e.byGuide {
		c.byGuide[k] = v
	}
	return c
}

// pkgMgr devuelve el gestor de paquetes preferido para la familia/versión.
func pkgMgr(h platform.Host) string {
	major, _ := strconv.Atoi(h.Distro.Major)
	switch h.Distro.Family {
	case "debian":
		return "apt-get"
	case "rhel", "oracle":
		if major > 0 && major <= 7 && h.Distro.ID != "fedora" {
			return "yum"
		}
		return "dnf"
	case "amazon":
		if major == 2 {
			return "yum"
		}
		return "dnf"
	case "fedora":
		return "dnf"
	case "suse":
		return "zypper"
	case "alpine":
		return "apk"
	case "arch":
		return "pacman"
	}
	return ""
}
