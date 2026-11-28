// Package detectors define la interfaz común de los detectores de cada dominio y el
// entorno (Env) que reciben: plataforma, FS de solo lectura, ejecutor de comandos
// permitidos, inventario, base de vulnerabilidades y motor de remediación.
package detectors

import (
	"context"
	"strings"
	"sync"

	"server-analytic/internal/findings"
	"server-analytic/internal/inventory"
	"server-analytic/internal/platform"
	"server-analytic/internal/remediation"
	"server-analytic/internal/sysexec"
	"server-analytic/internal/sysfs"
	"server-analytic/internal/vulndb"
	rs "server-analytic/pkg/reportschema"
)

// Detector analiza un dominio.
type Detector interface {
	// Domain devuelve el dominio (constantes de reportschema).
	Domain() string
	// Applicable indica si el detector aplica a este entorno; si no, el motivo.
	Applicable(env *Env) (ok bool, reason string)
	// Run ejecuta el análisis emitiendo hallazgos. Debe respetar ctx.
	Run(ctx context.Context, env *Env, emit Emitter) error
}

// Emitter recibe la salida de un detector.
type Emitter interface {
	// Finding emite un hallazgo (se muestra en vivo según la severidad).
	Finding(f rs.Finding)
	// Progress informa avance (items inspeccionados / total si se conoce).
	Progress(done int, total *int)
	// Warning emite una advertencia no fatal.
	Warning(code, msg string)
	// Limit marca el dominio como parcial por el motivo dado (limited_by + reason).
	Limit(limitedBy, reason string)
}

// Options son opciones del análisis visibles para los detectores.
type Options struct {
	FullDisk bool
	Yes      bool
	CPUs     int
}

// Env es el entorno compartido por los detectores.
type Env struct {
	Host        platform.Host
	FS          *sysfs.FS
	Exec        *sysexec.Runner
	Inventory   *inventory.Collector
	DB          *vulndb.DB // puede ser nil (sin base)
	Remediation *remediation.Engine
	System      SystemSource
	Options     Options
	// ExcludeDirs son rutas que no se analizan: la carpeta de la propia herramienta, sus
	// reportes y su base (evita que se analice a sí misma).
	ExcludeDirs []string

	mu    sync.Mutex
	skips []rs.SkippedCheck
	cache map[string]*cacheEntry
}

// Excluded indica si la ruta está dentro de un directorio excluido.
func (e *Env) Excluded(p string) bool {
	for _, d := range e.ExcludeDirs {
		if d != "" && (p == d || strings.HasPrefix(p, strings.TrimSuffix(d, "/")+"/")) {
			return true
		}
	}
	return false
}

// Admin indica si se ejecuta con privilegios de administrador.
func (e *Env) Admin() bool { return e.Host.Privilege == rs.PrivilegeAdmin }

// SkipCheck registra una verificación omitida por falta de privilegios (FR-006).
func (e *Env) SkipCheck(domain, check, reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.skips = append(e.skips, rs.SkippedCheck{Domain: domain, Check: check, Reason: reason})
}

// Skipped devuelve las verificaciones omitidas.
func (e *Env) Skipped() []rs.SkippedCheck {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]rs.SkippedCheck{}, e.skips...)
}

// Build construye un hallazgo completando riesgo, remediación y verificación desde la
// plantilla de su regla (si existe) con las variables dadas.
func (e *Env) Build(s findings.Spec, vars remediation.Vars) rs.Finding {
	s.HostID = e.Host.HostID
	if e.Remediation != nil && len(s.Guides) > 0 {
		chain := append(append([]string{}, s.Guides...), s.RuleID)
		if r, _, err := e.Remediation.RenderChain(chain, e.Host, vars); err == nil {
			if s.Risk == "" {
				s.Risk = r.Risk
			}
			if s.Remediation == nil {
				s.Remediation = r.Remediation
			}
			if s.Verification == nil {
				s.Verification = r.Verification
			}
		}
		// Si la guía no trae riesgo o verificación, se usan los de la regla.
		if (s.Risk == "" || s.Verification == nil) && e.Remediation.Has(s.RuleID) {
			if r, err := e.Remediation.Render(s.RuleID, e.Host, vars); err == nil {
				if s.Risk == "" {
					s.Risk = r.Risk
				}
				if s.Verification == nil {
					s.Verification = r.Verification
				}
			}
		}
	} else if e.Remediation != nil && e.Remediation.Has(s.RuleID) {
		if r, err := e.Remediation.Render(s.RuleID, e.Host, vars); err == nil {
			if s.Risk == "" {
				s.Risk = r.Risk
			}
			if s.Remediation == nil {
				s.Remediation = r.Remediation
			}
			if s.Verification == nil {
				s.Verification = r.Verification
			}
		}
	}
	if s.Risk == "" {
		s.Risk = s.Title
	}
	return findings.New(s)
}
