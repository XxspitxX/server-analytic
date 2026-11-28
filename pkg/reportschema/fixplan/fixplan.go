package fixplan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	rs "server-analytic/pkg/reportschema"
)

// Motivos (en inglés, para la UI) por los que una solución es solo guía en esta versión.
const (
	ReasonNotOnThisSystem = "apply is not available for this system yet"
	ReasonProject         = "requires project-specific steps"
	ReasonCutsAccess      = "may cut access to a running service"
	ReasonConfigReview    = "configuration changes need review"
	ReasonMaintenance     = "requires a maintenance window"
	ReasonManual          = "manual fix"
	ReasonLegacy          = "legacy binary: guide only"
	// Spec 007: motivos de las dependencias según dónde se encontraron.
	ReasonShipsWithApp   = "update the application that ships this program"
	ReasonOwnEnvironment = "update it in its own environment"
	ReasonDependencyFile = "update the project's dependency file"
)

// ID devuelve el identificador estable de una clave: "FIX-" + 6 hex en mayúsculas de sha256.
func ID(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "FIX-" + strings.ToUpper(hex.EncodeToString(sum[:3]))
}

// NormPath normaliza una ruta para comparar evidencia con el inventario (barras "/", limpia).
func NormPath(p string) string {
	if p == "" {
		return ""
	}
	return path.Clean(strings.ReplaceAll(p, "\\", "/"))
}

type group struct {
	fix      rs.Fix
	versions []string
	maxSev   int
	sevVer   string // versión corregida del hallazgo más grave (desempate de versiones)
	findings int
	vulns    int // hallazgos de vulnerabilidad (para el título de reinstall vs upgrade)
	malware  int
	domains  map[string]bool
	// firstTitle es el título del primer hallazgo: lo usan las soluciones individuales.
	firstTitle string
	// Spec 007: origen de las dependencias del grupo, dónde se actualizan (para el título),
	// dependencias distintas (soluciones por dueño) y si el grupo es de un dueño.
	origin  string
	where   string
	deps    map[string]bool
	byOwner string // nombre del dueño en soluciones app:* ("" si no)
}

// Build agrupa los hallazgos en soluciones (research R4). owners mapea ruta de archivo →
// paquete del SO dueño (puede ser nil, p. ej. en el flavor legacy). El resultado está
// ordenado (FR-010) y cada hallazgo pertenece a exactamente una solución (FR-011).
// Las soluciones salen como solo guía (Applyable=false) y sin FixCommand: el llamador decide.
func Build(findings []rs.Finding, owners map[string]string, osFamily, distroFamily string) []rs.Fix {
	norm := make(map[string]string, len(owners))
	for p, o := range owners {
		norm[NormPath(p)] = o
	}
	groups := map[string]*group{}
	var order []string
	for i := range findings {
		f := &findings[i]
		if isTestFixture(f) || operatorMarked(f) { // spec 007 FR-009 y spec 008 FR-019: pruebas y marcas del operador no generan soluciones
			continue
		}
		// spec 009 FR-005: el plano del re-análisis solo incluye lo que sigue abierto (y las
		// regresiones). Los resueltos y los no verificados salen del plan.
		if f.Status == rs.StatusResolved || f.Status == rs.StatusUnverified {
			continue
		}
		key, action, target, toVer := classify(f, norm)
		g, ok := groups[key]
		if !ok {
			g = &group{fix: rs.Fix{ID: ID(key), Key: key, Action: action, Target: target}, domains: map[string]bool{}, deps: map[string]bool{}}
			groups[key] = g
			order = append(order, key)
		}
		depInfo(g, f)
		// upgrade gana sobre reinstall cuando el mismo paquete tiene vulnerabilidades y malware.
		if action == rs.FixUpgrade && g.fix.Action == rs.FixReinstall {
			g.fix.Action = rs.FixUpgrade
			g.fix.Target.Kind = target.Kind
		}
		if f.Domain == rs.DomainMalware {
			g.malware++
		} else if f.Domain == rs.DomainOSPackages || f.Domain == rs.DomainAppDependencies {
			g.vulns++
		}
		if action == rs.FixQuarantine {
			if p := NormPath(str(f.Evidence["path"])); p != "" {
				g.fix.Target.Paths = append(g.fix.Target.Paths, p)
			}
		}
		if toVer != "" {
			g.versions = append(g.versions, toVer)
		}
		g.add(f, toVer)
	}
	mergeUnfixed(groups, &order)
	mergeOSOwned(groups, &order)
	out := make([]rs.Fix, 0, len(order))
	for _, k := range order {
		g := groups[k]
		if v := pickVersion(g.versions, g.sevVer); v != "" &&
			(g.fix.Action == rs.FixUpgrade || g.fix.Action == rs.FixUpdateDependency) {
			vv := v
			g.fix.ToVersion = &vv
			g.fix.ToVersionDev = IsDevVersion(v)
		}
		for d := range g.domains {
			g.fix.Domains = append(g.fix.Domains, d)
		}
		sort.Strings(g.fix.Domains)
		sort.Strings(g.fix.Target.Paths)
		g.fix.Title = title(g)
		if g.fix.Title == "" && g.firstTitle != "" {
			g.fix.Title = g.firstTitle
		}
		g.fix.GuideOnlyReason = defaultReason(g.fix.Action)
		if g.fix.Action == rs.FixUpdateDependency {
			g.fix.GuideOnlyReason = originReason(g.origin)
		}
		g.fix.FixAvailability = fixAvailability(g.fix) // spec 012 US3
		out = append(out, g.fix)
	}
	Sort(out)
	return out
}

// unfixedKey agrupa los paquetes del SO cuyas vulnerabilidades no tienen corrección publicada:
// no hay acción posible hoy más allá de vigilar y reducir exposición, así que listarlos uno
// por uno solo esconde lo accionable (en una estación típica son cientos).
const unfixedKey = "pkg-unfixed"

func mergeUnfixed(groups map[string]*group, order *[]string) {
	var keep []string
	var merged, only *group
	pkgs := 0
	for _, k := range *order {
		g := groups[k]
		if g.fix.Action != rs.FixUpgrade || len(g.versions) > 0 || g.malware > 0 {
			keep = append(keep, k)
			continue
		}
		if merged == nil {
			merged = &group{fix: rs.Fix{ID: ID(unfixedKey), Key: unfixedKey, Action: rs.FixManual,
				Target: rs.FixTarget{Kind: "package_set"}}, domains: map[string]bool{}}
		}
		pkgs++
		only = g
		merged.fix.Target.Paths = append(merged.fix.Target.Paths, g.fix.Target.Name)
		merged.absorb(g)
		delete(groups, k)
	}
	if merged == nil {
		return
	}
	if pkgs == 1 { // un solo paquete: queda como su propia solución, con su clave "pkg:<nombre>"
		// (la que busca mergeOSOwned) y su objetivo original (ecosistema incluido).
		*order = append(keep, only.fix.Key)
		groups[only.fix.Key] = only
		return
	}
	merged.fix.Target.Name = fmt.Sprintf("%d packages", pkgs)
	groups[unfixedKey] = merged
	*order = append(keep, unfixedKey)
}

// absorb suma los hallazgos de otro grupo.
func (g *group) absorb(o *group) {
	g.findings += o.findings
	g.vulns += o.vulns
	g.fix.Fingerprints = append(g.fix.Fingerprints, o.fix.Fingerprints...)
	for d := range o.domains {
		g.domains[d] = true
	}
	c, oc := &g.fix.Counts, o.fix.Counts
	c.Critical += oc.Critical
	c.High += oc.High
	c.Medium += oc.Medium
	c.Low += oc.Low
	c.Info += oc.Info
	c.Total += oc.Total
	if r := rs.SeverityRank(o.fix.Severity); r > g.maxSev || g.fix.Severity == "" {
		g.fix.Severity, g.maxSev = o.fix.Severity, r
	}
	if o.fix.Score > g.fix.Score {
		g.fix.Score = o.fix.Score
	}
	g.fix.RequiresAdmin = g.fix.RequiresAdmin || o.fix.RequiresAdmin
}

func (g *group) add(f *rs.Finding, toVer string) {
	if g.firstTitle == "" {
		g.firstTitle = f.Title
	}
	g.findings++
	g.fix.Fingerprints = append(g.fix.Fingerprints, f.Fingerprint)
	g.domains[f.Domain] = true
	c := &g.fix.Counts
	switch f.Severity {
	case rs.SeverityCritical:
		c.Critical++
	case rs.SeverityHigh:
		c.High++
	case rs.SeverityMedium:
		c.Medium++
	case rs.SeverityLow:
		c.Low++
	default:
		c.Info++
	}
	c.Total++
	if r := rs.SeverityRank(f.Severity); r > g.maxSev || g.fix.Severity == "" {
		g.fix.Severity = f.Severity
		g.maxSev = r
		if toVer != "" {
			g.sevVer = toVer
		}
	}
	if f.PriorityScore > g.fix.Score {
		g.fix.Score = f.PriorityScore
	}
	if f.Remediation != nil {
		for _, s := range f.Remediation.Steps {
			if s.RequiresAdmin {
				g.fix.RequiresAdmin = true
			}
			if s.RequiresReboot {
				g.fix.RequiresReboot = true
			}
		}
	}
}

// classify devuelve la clave de agrupación, la acción, el objetivo y la versión corregida.
func classify(f *rs.Finding, owners map[string]string) (key, action string, t rs.FixTarget, toVer string) {
	comp, _ := f.Evidence["component"].(map[string]interface{})
	switch {
	case f.Domain == rs.DomainOSPackages && comp != nil && (f.RuleID == "SA-VULN-OS-001" || f.RuleID == "SA-VULN-OS-003"):
		name := str(comp["name"])
		return "pkg:" + name, rs.FixUpgrade,
			rs.FixTarget{Kind: "package", Name: name, Ecosystem: str(comp["ecosystem"])}, str(f.Evidence["fixed_version"])
	case f.Domain == rs.DomainAppDependencies && comp != nil:
		name, eco, loc := str(comp["name"]), str(comp["ecosystem"]), str(comp["location"])
		toVer := str(f.Evidence["fixed_version"])
		if tv := str(f.Evidence["target_version"]); tv != "" { // spec 007: una versión por componente
			toVer = tv
		}
		// Spec 007 (Principio IV, análisis C1): una solución por dueño cuando la acción es
		// actualizar la aplicación o el paquete que trae el programa.
		if o, _ := comp["owner"].(map[string]interface{}); o != nil && str(comp["origin"]) != rs.OriginManifest {
			kind, oname, dir := str(o["kind"]), str(o["name"]), str(o["dir"])
			switch kind {
			case rs.OwnerOSPackage:
				if oname != "" {
					return "app:os_package:" + oname, rs.FixUpdateDependency, rs.FixTarget{Kind: "package", Name: oname}, ""
				}
			case rs.OwnerSnap, rs.OwnerFlatpak, rs.OwnerHomebrew:
				if oname != "" {
					return "app:" + kind + ":" + oname, rs.FixUpdateDependency, rs.FixTarget{Kind: "application", Name: oname, Location: dir}, ""
				}
			case rs.OwnerVendor, rs.OwnerToolchain, rs.OwnerCache:
				if dir != "" {
					return "app:" + kind + ":" + dir, rs.FixUpdateDependency, rs.FixTarget{Kind: "application", Name: oname, Location: dir}, ""
				}
			case rs.OwnerSource:
				if dir != "" {
					return "dep:" + eco + ":" + name + ":owner:" + dir, rs.FixUpdateDependency,
						rs.FixTarget{Kind: "dependency", Name: name, Ecosystem: eco, Location: dir}, toVer
				}
			}
		}
		return "dep:" + eco + ":" + name + ":" + loc, rs.FixUpdateDependency,
			rs.FixTarget{Kind: "dependency", Name: name, Ecosystem: eco, Location: loc}, toVer
	case f.Domain == rs.DomainMalware:
		p := NormPath(str(f.Evidence["path"]))
		if pkg, ok := owners[p]; ok && pkg != "" {
			return "pkg:" + pkg, rs.FixReinstall, rs.FixTarget{Kind: "package", Name: pkg}, ""
		}
		if eco, name, root, ok := dependencyOf(p); ok {
			return "dep:" + eco + ":" + name + ":" + root, rs.FixReinstallDependency,
				rs.FixTarget{Kind: "dependency", Name: name, Ecosystem: eco, Location: root}, ""
		}
		dir := path.Dir(p)
		return "quarantine:" + dir, rs.FixQuarantine, rs.FixTarget{Kind: "file_set", Name: dir}, ""
	case f.Domain == rs.DomainNetworkPorts:
		proto := str(f.Evidence["protocol"])
		if len(proto) > 3 {
			proto = proto[:3]
		}
		port := num(f.Evidence["port"])
		if port > 0 && proto != "" {
			k := fmt.Sprintf("port:%s:%d", proto, port)
			return k, rs.FixClosePort, rs.FixTarget{Kind: "port", Name: fmt.Sprintf("%d/%s", port, proto), Port: port, Proto: proto}, ""
		}
	case f.Domain == rs.DomainHardening:
		if tgt := str(f.Evidence["target"]); isFilePath(tgt) {
			p := NormPath(tgt)
			return "config:" + p, rs.FixEditConfig, rs.FixTarget{Kind: "config", Name: p}, ""
		}
	case f.Domain == rs.DomainPatchLevel:
		switch f.RuleID {
		case "SA-PATCH-RBT-001":
			return "patch:reboot", rs.FixReboot, rs.FixTarget{Kind: "system", Name: "reboot"}, ""
		case "SA-PATCH-EOL-001", "SA-PATCH-WIN-001":
			return "patch:" + f.RuleID, rs.FixUpgradeOS, rs.FixTarget{Kind: "system", Name: "os"}, ""
		}
	}
	return "finding:" + f.Fingerprint, rs.FixManual, rs.FixTarget{Kind: "system", Name: f.RuleID}, ""
}

var (
	reNode  = regexp.MustCompile(`^(.*/node_modules/)((?:@[^/]+/)?[^/]+)/`)
	rePy    = regexp.MustCompile(`^(.*/(?:site|dist)-packages/)([A-Za-z0-9_.\-]+?)(?:-[0-9][^/]*\.(?:dist|egg)-info)?/`)
	reGem   = regexp.MustCompile(`^(.*/gems/)([A-Za-z0-9_.\-]+?)-([0-9][^/]*)/`)
	reM2    = regexp.MustCompile(`^(.*/\.m2/repository/(?:.+/)?)([^/]+)/([^/]+)/[^/]+$`)
	reVend  = regexp.MustCompile(`^(.*/vendor/)([^/]+(?:/[^/]+){0,2})/`)
	reWinDr = regexp.MustCompile(`^[A-Za-z]:/`)
)

// dependencyOf atribuye una ruta a una dependencia de aplicación por su estructura de carpetas.
func dependencyOf(p string) (eco, name, root string, ok bool) {
	if m := reNode.FindStringSubmatch(p); m != nil {
		return "npm", m[2], m[1] + m[2], true
	}
	if m := rePy.FindStringSubmatch(p); m != nil {
		return "pypi", m[2], m[1] + m[2], true
	}
	if m := reGem.FindStringSubmatch(p); m != nil {
		return "rubygems", m[2], m[1] + m[2] + "-" + m[3], true
	}
	if m := reM2.FindStringSubmatch(p); m != nil {
		return "maven", m[2], m[1] + m[2] + "/" + m[3], true
	}
	if m := reVend.FindStringSubmatch(p); m != nil {
		return "vendor", m[2], m[1] + m[2], true
	}
	return "", "", "", false
}

func isFilePath(s string) bool {
	s = strings.ReplaceAll(s, "\\", "/")
	return strings.HasPrefix(s, "/") || reWinDr.MatchString(s)
}

func title(g *group) string {
	f := g.fix
	switch f.Action {
	case rs.FixUpgrade:
		if f.ToVersion != nil {
			return fmt.Sprintf("Actualizar %s a %s", f.Target.Name, *f.ToVersion)
		}
		return fmt.Sprintf("Actualizar %s (sin versión corregida publicada)", f.Target.Name)
	case rs.FixReinstall:
		return fmt.Sprintf("Reinstalar %s (%d alertas de malware)", f.Target.Name, g.malware)
	case rs.FixUpdateDependency:
		if g.byOwner != "" { // spec 007: una solución por aplicación o paquete dueño
			n := len(g.deps)
			s := "s"
			if n == 1 {
				s = ""
			}
			if f.Target.Kind == "package" {
				return fmt.Sprintf("Actualizar el paquete %s (%d dependencia%s vulnerable%s en sus programas)", g.byOwner, n, s, s)
			}
			if strings.HasPrefix(f.Key, "app:"+rs.OwnerCache+":") {
				return fmt.Sprintf("Limpiar la caché %s en %s (%d dependencia%s vulnerable%s)", g.byOwner, f.Target.Location, n, s, s)
			}
			if strings.HasPrefix(f.Key, "app:"+rs.OwnerToolchain+":") {
				return fmt.Sprintf("Actualizar o borrar la instalación de %s en %s (%d dependencia%s vulnerable%s)", g.byOwner, f.Target.Location, n, s, s)
			}
			return fmt.Sprintf("Actualizar %s (%d dependencia%s vulnerable%s)", g.byOwner, n, s, s)
		}
		where := f.Target.Location
		if g.where != "" {
			where = g.where
		}
		if f.ToVersion != nil {
			t := fmt.Sprintf("Actualizar %s a %s en %s", f.Target.Name, *f.ToVersion, where)
			if f.ToVersionDev {
				t += " (versión de desarrollo)"
			}
			return t
		}
		return fmt.Sprintf("Actualizar %s en %s", f.Target.Name, where)
	case rs.FixReinstallDependency:
		return fmt.Sprintf("Reinstalar la dependencia %s (%d alertas de malware)", f.Target.Name, g.malware)
	case rs.FixQuarantine:
		return fmt.Sprintf("Poner en cuarentena %d archivos en %s", len(f.Target.Paths), f.Target.Name)
	case rs.FixClosePort:
		return fmt.Sprintf("Cerrar el puerto %s", f.Target.Name)
	case rs.FixEditConfig:
		return fmt.Sprintf("Corregir %s (%d controles)", f.Target.Name, g.findings)
	case rs.FixReboot:
		return "Reiniciar el equipo para aplicar las actualizaciones"
	case rs.FixUpgradeOS:
		return "Actualizar el sistema operativo"
	case rs.FixManual:
		if f.Key == unfixedKey {
			return fmt.Sprintf("Vigilar %d paquetes con vulnerabilidades sin corrección publicada", len(f.Target.Paths))
		}
	}
	return ""
}

// isTestFixture indica si el hallazgo es de un archivo de prueba (spec 007, FR-009).
func isTestFixture(f *rs.Finding) bool {
	b, _ := f.Evidence["test_fixture"].(bool)
	return b
}

// operatorMarked indica si el operador marcó el hallazgo como falso positivo o aceptado
// (constitución IV, "Marcas del operador"; spec 008 FR-019): sale del plan.
func operatorMarked(f *rs.Finding) bool {
	_, ok := f.Evidence["operator_mark"]
	return ok
}

// depInfo guarda en el grupo el origen, dónde se actualiza y las dependencias (spec 007).
func depInfo(g *group, f *rs.Finding) {
	if f.Domain != rs.DomainAppDependencies {
		return
	}
	comp, _ := f.Evidence["component"].(map[string]interface{})
	if comp == nil {
		return
	}
	g.deps[str(comp["name"])] = true
	if g.origin == "" {
		g.origin = str(comp["origin"])
	}
	if strings.HasPrefix(g.fix.Key, "app:") {
		if g.byOwner == "" {
			g.byOwner = g.fix.Target.Name
			if g.byOwner == "" {
				g.byOwner = path.Base(g.fix.Target.Location)
			}
		}
		if loc := str(comp["location"]); loc != "" && !contains(g.fix.Target.Paths, loc) {
			g.fix.Target.Paths = append(g.fix.Target.Paths, loc)
		}
		return
	}
	if g.where != "" {
		return
	}
	switch str(comp["origin"]) {
	case rs.OriginInstalled:
		if e, _ := comp["env"].(map[string]interface{}); e != nil {
			g.where = str(e["root"])
		}
	case rs.OriginManifest:
		g.where = str(comp["project_dir"])
	case rs.OriginBinary:
		if o, _ := comp["owner"].(map[string]interface{}); o != nil {
			g.where = str(o["dir"])
		}
	}
}

func contains(s []string, x string) bool {
	for _, v := range s {
		if v == x {
			return true
		}
	}
	return false
}

// mergeOSOwned une las soluciones "app:os_package:<pkg>" (programas de un paquete del SO con
// dependencias vulnerables) con la solución "pkg:<pkg>" del mismo paquete cuando existe: la
// acción es la misma, actualizar el paquete (Principio IV). La solución del paquete conserva su
// versión y su acción.
func mergeOSOwned(groups map[string]*group, order *[]string) {
	var keep []string
	for _, k := range *order {
		if pkg, ok := strings.CutPrefix(k, "app:os_package:"); ok {
			if dst, ok := groups["pkg:"+pkg]; ok {
				dst.absorb(groups[k])
				delete(groups, k)
				continue
			}
		}
		keep = append(keep, k)
	}
	*order = keep
}

// originReason es el motivo de "solo guía" de una dependencia según su origen (spec 007).
func originReason(origin string) string {
	switch origin {
	case rs.OriginBinary, rs.OriginToolchain:
		return ReasonShipsWithApp
	case rs.OriginInstalled:
		return ReasonOwnEnvironment
	case rs.OriginManifest:
		return ReasonDependencyFile
	}
	return ReasonProject
}

func defaultReason(action string) string {
	switch action {
	case rs.FixUpgrade, rs.FixReinstall, rs.FixQuarantine:
		return ReasonNotOnThisSystem
	case rs.FixUpdateDependency, rs.FixReinstallDependency:
		return ReasonProject
	case rs.FixClosePort:
		return ReasonCutsAccess
	case rs.FixEditConfig:
		return ReasonConfigReview
	case rs.FixUpgradeOS, rs.FixReboot:
		return ReasonMaintenance
	}
	return ReasonManual
}

// Sort ordena por severidad ↓, score ↓, cantidad de hallazgos ↓ e ID ↑ (FR-010). La solución
// "vigilar paquetes sin corrección publicada" va siempre al final: es informativa, no hay
// acción posible hoy, y no debe tapar lo accionable (SC-005).
func Sort(fixes []rs.Fix) {
	sort.SliceStable(fixes, func(i, j int) bool {
		a, b := fixes[i], fixes[j]
		if (a.Key == unfixedKey) != (b.Key == unfixedKey) {
			return b.Key == unfixedKey
		}
		if ra, rb := rs.SeverityRank(a.Severity), rs.SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.Counts.Total != b.Counts.Total {
			return a.Counts.Total > b.Counts.Total
		}
		return a.ID < b.ID
	})
}

// NewPlan arma el FixPlan con sus totales.
func NewPlan(fixes []rs.Fix) *rs.FixPlan {
	p := &rs.FixPlan{Fixes: fixes}
	p.Totals.Fixes = len(fixes)
	for _, f := range fixes {
		p.Totals.FindingsCovered += f.Counts.Total
		p.Totals.BySeverity.Critical += f.Counts.Critical
		p.Totals.BySeverity.High += f.Counts.High
		p.Totals.BySeverity.Medium += f.Counts.Medium
		p.Totals.BySeverity.Low += f.Counts.Low
		p.Totals.BySeverity.Info += f.Counts.Info
	}
	if p.Fixes == nil {
		p.Fixes = []rs.Fix{}
	}
	return p
}

// PickVersion devuelve la mayor de las versiones corregidas: la mínima que corrige todos los
// avisos (spec 007, R6). fallback se usa si dos versiones no se pueden comparar.
func PickVersion(vs []string, fallback string) string { return pickVersion(vs, fallback) }

var (
	reGoPseudo    = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)-(?:[0-9A-Za-z.-]+\.)?0\.\d{14}-[0-9a-f]{12}$`)
	reGoPseudoOld = regexp.MustCompile(`^v?0\.0\.0-\d{14}-[0-9a-f]{12}$`)
	rePrerelease  = regexp.MustCompile(`(?i)(-(rc|beta|alpha|pre|preview|dev)[.\d]*|\.dev\d*|\d(a|b|rc)\d+)$`)
)

// IsDevVersion indica si v es una versión de desarrollo: pseudo-versión de Go o prerelease
// (spec 007, R6).
func IsDevVersion(v string) bool {
	return reGoPseudo.MatchString(v) || reGoPseudoOld.MatchString(v) || rePrerelease.MatchString(v)
}

// ReleaseHint devuelve la primera versión publicada que incluye una pseudo-versión de Go:
// "X.Y.Z-0.<fecha>-<commit>" es posterior a X.Y.(Z-1) y "X.Y.Z-pre.0.<fecha>-<commit>" es
// posterior a la prerelease; en los dos casos la primera publicada es X.Y.Z. "" si no se puede
// deducir (por ejemplo v0.0.0-<fecha>-<commit>, sin etiqueta previa).
func ReleaseHint(v string) string {
	m := reGoPseudo.FindStringSubmatch(v)
	if m == nil {
		return ""
	}
	return m[1] + "." + m[2] + "." + m[3]
}

// pickVersion devuelve la mayor versión corregida del grupo: la mínima que corrige todo
// (FR-009). Si dos versiones no se pueden comparar, gana la del hallazgo más grave.
func pickVersion(vs []string, fallback string) string {
	best := ""
	for _, v := range vs {
		if v == "" {
			continue
		}
		if best == "" {
			best = v
			continue
		}
		c, ok := compareVersions(v, best)
		if !ok {
			return fallback
		}
		if c > 0 {
			best = v
		}
	}
	return best
}

// compareVersions compara por segmentos numéricos y alfabéticos (epoch "N:" incluida).
// ok=false si alguna no tiene dígitos.
func compareVersions(a, b string) (int, bool) {
	ta, tb := tokens(a), tokens(b)
	if !hasDigit(a) || !hasDigit(b) {
		return 0, false
	}
	for i := 0; i < len(ta) || i < len(tb); i++ {
		if i >= len(ta) {
			return -1, true
		}
		if i >= len(tb) {
			return 1, true
		}
		x, y := ta[i], tb[i]
		nx, ex := strconv.Atoi(x)
		ny, ey := strconv.Atoi(y)
		switch {
		case ex == nil && ey == nil:
			if nx != ny {
				if nx > ny {
					return 1, true
				}
				return -1, true
			}
		case ex == nil: // número > texto
			return 1, true
		case ey == nil:
			return -1, true
		default:
			if x != y {
				if x > y {
					return 1, true
				}
				return -1, true
			}
		}
	}
	return 0, true
}

func tokens(v string) []string {
	var out []string
	cur := ""
	digit := false
	for _, r := range v {
		isD := r >= '0' && r <= '9'
		isA := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		if !isD && !isA {
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
			continue
		}
		if cur != "" && isD != digit {
			out = append(out, cur)
			cur = ""
		}
		cur += string(r)
		digit = isD
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func hasDigit(s string) bool { return strings.ContainsAny(s, "0123456789") }

func str(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func num(v interface{}) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case uint16:
		return int(n)
	case uint32:
		return int(n)
	case string:
		i, _ := strconv.Atoi(n)
		return i
	}
	return 0
}

// Representative devuelve el hallazgo cuyos pasos se muestran para la solución: en upgrade,
// el que pide justamente to_version (la versión mínima que corrige todo, FR-009); si no, el
// primero con remediación. covered son los hallazgos de la solución.
func Representative(fx rs.Fix, covered []rs.Finding) *rs.Finding {
	if len(covered) == 0 {
		return nil
	}
	if fx.ToVersion != nil {
		for i := range covered {
			if fv, _ := covered[i].Evidence["fixed_version"].(string); fv == *fx.ToVersion && covered[i].Remediation != nil {
				return &covered[i]
			}
		}
	}
	for i := range covered {
		if covered[i].Remediation != nil {
			return &covered[i]
		}
	}
	return &covered[0]
}

// Covered devuelve los hallazgos de la solución, en el orden de sus fingerprints.
func Covered(fx rs.Fix, byFP map[string]*rs.Finding) []rs.Finding {
	out := make([]rs.Finding, 0, len(fx.Fingerprints))
	for _, fp := range fx.Fingerprints {
		if f, ok := byFP[fp]; ok {
			out = append(out, *f)
		}
	}
	return out
}

// CompareVersions compara dos versiones por segmentos (ok=false si no son comparables).
func CompareVersions(a, b string) (int, bool) { return compareVersions(a, b) }

// applySupport son las acciones y familias que el modo Apply implementa (research R5).
var applySupport = map[string]map[string]bool{
	rs.FixUpgrade:   {"debian": true, "rhel": true, "oracle": true, "amazon": true, "fedora": true, "suse": true, "alpine": true, "arch": true, "darwin": true, "windows": true},
	rs.FixReinstall: {"debian": true, "rhel": true, "oracle": true, "amazon": true, "fedora": true, "suse": true, "alpine": true, "arch": true, "darwin": true},
}

// VerifiedFamilies son las familias cuya prueba de aplicación pasó (tests/integration
// TestApply en contenedores; macOS y Windows por CI, job "apply"). Constitución VII: una
// familia sin prueba en verde queda como guía.
var VerifiedFamilies = map[string]bool{
	"debian": true, "rhel": true, "oracle": true, "amazon": true, "fedora": true, "suse": true, "alpine": true, "arch": true,
}

// Implemented indica si el modo Apply tiene una acción para esa familia (aunque no esté
// verificada).
func Implemented(action, family string) bool {
	if action == rs.FixQuarantine {
		return true
	}
	return applySupport[action][family]
}

// Applyable indica si una acción es aplicable en una familia: implementada y verificada. La
// cuarentena está implementada en Go y vale para todas las familias.
func Applyable(action, family string) bool {
	if action == rs.FixQuarantine {
		return true
	}
	return applySupport[action][family] && VerifiedFamilies[family]
}

// fixAvailability deriva la disponibilidad de la corrección de una solución (spec 012, US3).
// Para el grupo sin corrección publicada usamos "no_fix_data" (honesto): cuando la base no trae la
// versión corregida no afirmamos "no hay fix" — decimos que no se pudo determinar (X1).
func fixAvailability(f rs.Fix) string {
	switch {
	case f.Key == unfixedKey:
		return rs.FixAvailNoFixData
	case f.ToVersionDev:
		return rs.FixAvailDevOnly
	case f.ToVersion != nil && *f.ToVersion != "":
		return rs.FixAvailAvailable
	default:
		return rs.FixAvailNoFixData
	}
}
