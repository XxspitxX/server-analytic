// Package persistence enumera mecanismos de persistencia y señala los no estándar o sin
// dueño conocido (FR-012; MITRE ATT&CK TA0003).
package persistence

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"strings"

	"server-analytic/internal/detectors"
	"server-analytic/internal/findings"
	"server-analytic/internal/remediation"
	rs "server-analytic/pkg/reportschema"
)

// Item es un mecanismo de persistencia encontrado.
type Item struct {
	Rule      string
	Mechanism string
	Location  string
	Target    string
	Owner     string
	User      string
	Reasons   []string
	Severity  string // si se fija, prevalece
}

var (
	reDownloadExec = regexp.MustCompile(`(?i)((curl|wget|fetch)\b[^|;]*\|\s*(ba|z|da)?sh\b|base64\s+(-d|--decode)|/dev/tcp/|\bnc(at)?\b.*-e\s|python[23]?\s+-c|powershell(\.exe)?\s+.*-(enc|encodedcommand)\b|frombase64string|iex\s*\(|invoke-expression|downloadstring)`)
	reTempPath     = regexp.MustCompile(`(?i)(^|[\s"'=])(/tmp/|/var/tmp/|/dev/shm/|[a-z]:\\(windows\\)?temp\\|\\appdata\\local\\temp\\|/private/tmp/)`)
	reSegments     = regexp.MustCompile(`&&|\|\||;|\|`)
)

const (
	reasonDownload   = "download_exec"
	reasonTemp       = "temp_path"
	reasonUnpackaged = "unpackaged"
	reasonPreload    = "ld_preload"
	reasonForcedCmd  = "forced_command"
	reasonUnowned    = "unowned_config"
)

// exists permite verificar que un binario exista antes de marcarlo "sin paquete".
var exists = func(string) bool { return true }

// classify agrega razones a partir del comando/objetivo.
func classify(it *Item, owners map[string]string, checkOwner bool) {
	t := it.Target
	if reDownloadExec.MatchString(t) {
		it.Reasons = append(it.Reasons, reasonDownload)
	}
	if reTempPath.MatchString(t) {
		it.Reasons = append(it.Reasons, reasonTemp)
	}
	if checkOwner && len(owners) > 0 {
		for _, bin := range commandBinaries(t) {
			if owners[bin] == "" && !trusted(bin) && exists(bin) {
				it.Reasons = append(it.Reasons, reasonUnpackaged)
				break
			}
		}
	}
}

// commandBinaries devuelve los ejecutables con ruta absoluta que inician cada segmento
// del comando (separado por &&, ||, ; o |).
func commandBinaries(cmd string) []string {
	var out []string
	for _, seg := range reSegments.Split(cmd, -1) {
		f := strings.Fields(strings.TrimSpace(seg))
		for len(f) > 0 && (strings.Contains(f[0], "=") || f[0] == "exec" || f[0] == "nohup" || f[0] == "sudo") {
			f = f[1:]
		}
		if len(f) > 0 && strings.HasPrefix(f[0], "/") && len(f[0]) > 1 && !strings.HasSuffix(f[0], "/") {
			out = append(out, strings.Trim(f[0], `"'`))
		}
	}
	return out
}

func trusted(bin string) bool {
	for _, p := range []string{"/opt/", "/usr/local/", "/snap/", "/home/linuxbrew/", "/nix/store/"} {
		if strings.HasPrefix(bin, p) {
			return true
		}
	}
	return false
}

func severity(it Item) string {
	if it.Severity != "" {
		return it.Severity
	}
	has := map[string]bool{}
	for _, r := range it.Reasons {
		has[r] = true
	}
	switch {
	case has[reasonPreload]:
		return rs.SeverityCritical
	case has[reasonDownload] && has[reasonTemp]:
		return rs.SeverityCritical
	case has[reasonDownload], has[reasonTemp]:
		return rs.SeverityHigh
	case has[reasonForcedCmd]:
		return rs.SeverityMedium
	case has[reasonUnpackaged]:
		return rs.SeverityLow
	case has[reasonUnowned]:
		return rs.SeverityLow
	}
	return rs.SeverityInfo
}

var reasonText = map[string]string{
	reasonDownload: "descarga y ejecuta código", reasonTemp: "ejecuta desde ruta temporal",
	reasonUnpackaged: "binario sin paquete dueño", reasonPreload: "precarga de librerías en todos los procesos",
	reasonForcedCmd: "llave SSH con comando forzado", reasonUnowned: "configuración sin paquete dueño",
}

// Detector de persistencia.
type Detector struct{}

// Domain implementa detectors.Detector.
func (Detector) Domain() string { return rs.DomainPersistence }

// Applicable implementa detectors.Detector.
func (Detector) Applicable(*detectors.Env) (bool, string) { return true, "" }

// Items devuelve todas las entradas de persistencia del equipo (las mismas que revisa Run).
// La comprobación en vivo de la consola (internal/inspect) las filtra por ruta. Si env no
// tiene inventario, las entradas no traen el paquete dueño.
func Items(ctx context.Context, env *detectors.Env) []Item {
	var items []Item
	switch env.Host.OSFamily {
	case "windows":
		items = append(items, windowsTasks(env)...)
		items = append(items, registryItems(ctx, env)...)
	case "darwin":
		items = darwinItems(env)
	default:
		owners := map[string]string{}
		if env.Inventory != nil {
			if inv, _ := env.Inventory.Get(ctx); inv != nil {
				owners = inv.FileOwner
			}
		}
		items = linuxItems(env, owners)
	}
	return items
}

// Run implementa detectors.Detector.
func (Detector) Run(ctx context.Context, env *detectors.Env, emit detectors.Emitter) error {
	items := Items(ctx, env)
	total := len(items)
	emit.Progress(0, &total)
	for i, it := range items {
		emit.Progress(i+1, &total)
		if len(it.Reasons) == 0 {
			continue
		}
		emit.Finding(build(env, it))
	}
	return nil
}

func build(env *detectors.Env, it Item) rs.Finding {
	var texts []string
	for _, r := range it.Reasons {
		texts = append(texts, reasonText[r])
	}
	ev := map[string]any{"mechanism": it.Mechanism, "location": it.Location, "target": truncate(it.Target, 512), "reasons": it.Reasons}
	if it.Owner != "" {
		ev["owner_package"] = it.Owner
	}
	if it.User != "" {
		ev["user"] = it.User
	}
	sev := severity(it)
	return env.Build(findings.Spec{
		RuleID: it.Rule, Domain: rs.DomainPersistence, Category: "Persistencia",
		Title:           fmt.Sprintf("Persistencia no estándar (%s) en %s: %s", it.Mechanism, it.Location, strings.Join(texts, ", ")),
		Severity:        sev,
		EvidenceKey:     it.Mechanism + "|" + it.Location + "|" + it.Target,
		Evidence:        ev,
		Exposure:        rs.ExposureNone,
		ConfirmedThreat: sev == rs.SeverityCritical,
		References:      []rs.Reference{{Type: "mitre", ID: "TA0003"}},
	}, remediation.Vars{"Location": it.Location, "Target": truncate(it.Target, 200), "Mechanism": it.Mechanism,
		"Name": path.Base(strings.ReplaceAll(it.Location, `\`, "/")), "User": it.User, "Reasons": strings.Join(texts, ", ")})
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
