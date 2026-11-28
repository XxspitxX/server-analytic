// Package processes identifica procesos y programas sospechosos (FR-011).
package processes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"

	"server-analytic/internal/detectors"
	"server-analytic/internal/findings"
	"server-analytic/internal/remediation"
	rs "server-analytic/pkg/reportschema"
)

// Razones de sospecha.
const (
	ReasonUnpackaged    = "unpackaged"
	ReasonTempPath      = "temp_path"
	ReasonDeleted       = "deleted_binary"
	ReasonMasquerade    = "masquerade"
	ReasonIOC           = "ioc_match"
	ReasonSuspiciousNet = "suspicious_network"
)

// RuleID por razón principal.
var ruleByReason = map[string]string{
	ReasonIOC:           "SA-PROC-SUS-005",
	ReasonDeleted:       "SA-PROC-SUS-003",
	ReasonMasquerade:    "SA-PROC-SUS-004",
	ReasonTempPath:      "SA-PROC-SUS-002",
	ReasonSuspiciousNet: "SA-PROC-SUS-006",
	ReasonUnpackaged:    "SA-PROC-SUS-001",
}

var reasonOrder = []string{ReasonIOC, ReasonDeleted, ReasonMasquerade, ReasonTempPath, ReasonSuspiciousNet, ReasonUnpackaged}

// Nombres de procesos del sistema y sus rutas legítimas.
var systemNames = map[string][]string{
	"sshd": {"/usr/sbin/sshd", "/usr/bin/sshd"}, "systemd": {"/usr/lib/systemd/systemd", "/lib/systemd/systemd", "/sbin/init", "/usr/sbin/init"},
	"cron": {"/usr/sbin/cron", "/usr/sbin/crond"}, "crond": {"/usr/sbin/crond"}, "kworker": {}, "kthreadd": {},
	"svchost.exe": {`c:\windows\system32\svchost.exe`, `c:\windows\syswow64\svchost.exe`},
	"lsass.exe":   {`c:\windows\system32\lsass.exe`}, "csrss.exe": {`c:\windows\system32\csrss.exe`},
	"explorer.exe": {`c:\windows\explorer.exe`}, "winlogon.exe": {`c:\windows\system32\winlogon.exe`},
	"services.exe": {`c:\windows\system32\services.exe`}, "launchd": {"/sbin/launchd"},
	"dbus-daemon": {"/usr/bin/dbus-daemon"}, "rsyslogd": {"/usr/sbin/rsyslogd"},
}

var tempPrefixes = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"}
var reWinTemp = regexp.MustCompile(`(?i)\\(windows\\temp|appdata\\local\\temp|temp)\\`)

// Puertos remotos "normales" para conexiones salientes.
var normalRemote = map[uint32]bool{53: true, 80: true, 123: true, 443: true}

var reSecretArg = regexp.MustCompile(`(?i)((?:^|\s)--?(?:password|passwd|pass|token|secret|api[-_]?key)[=\s]+|(?:^|\s)-p)(\S+)|((?:token|secret|password|passwd|apikey)=)(\S+)`)

// Detector de procesos.
type Detector struct{}

// Domain implementa detectors.Detector.
func (Detector) Domain() string { return rs.DomainProcesses }

// Applicable implementa detectors.Detector.
func (Detector) Applicable(env *detectors.Env) (bool, string) {
	return env.System != nil, "sin acceso a procesos"
}

// Run implementa detectors.Detector.
func (Detector) Run(ctx context.Context, env *detectors.Env, emit detectors.Emitter) error {
	procs, err := env.Procs(ctx)
	if err != nil {
		return err
	}
	if !env.Admin() {
		env.SkipCheck(rs.DomainProcesses, "ejecutables de procesos de otros usuarios", "requiere privilegios de administrador")
	}
	inv, _ := env.Inventory.Get(ctx)
	owners := map[string]string{}
	if inv != nil {
		owners = inv.FileOwner
	}
	socks, _ := env.Sockets(ctx)
	outbound := map[int32][]string{}
	for _, s := range socks {
		if s.State == "ESTABLISHED" && s.RemoteAddr != "" && !detectors.IsLoopback(s.RemoteAddr) && !normalRemote[s.RemotePort] && s.LocalPort > 1024 {
			outbound[s.PID] = append(outbound[s.PID], fmt.Sprintf("%s:%d", s.RemoteAddr, s.RemotePort))
		}
	}
	hasOwnerData := len(owners) > 0
	total := len(procs)
	emit.Progress(0, &total)
	for i, p := range procs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		emit.Progress(i+1, &total)
		if p.Exe == "" {
			continue // procesos del kernel o sin acceso
		}
		var reasons []string
		lexe := strings.ToLower(p.Exe)
		if isTemp(p.Exe) {
			reasons = append(reasons, ReasonTempPath)
		}
		if p.Deleted {
			reasons = append(reasons, ReasonDeleted)
		}
		if hasOwnerData && env.Host.IsLinux() && owners[p.Exe] == "" && !p.Deleted && !userInstalled(p.Exe) {
			reasons = append(reasons, ReasonUnpackaged)
		}
		if masquerade(p.Name, lexe) && (owners[p.Exe] == "" || exactSystemName(p.Name, lexe)) {
			reasons = append(reasons, ReasonMasquerade)
		}
		sum := ""
		if env.DB != nil && env.DB.MalwareHashCount() > 0 && !p.Deleted {
			if h, ok := hashFile(env, p.Exe); ok {
				sum = hex.EncodeToString(h[:])
				if env.DB.HasMalwareHash(h) {
					reasons = append(reasons, ReasonIOC)
				}
			}
		}
		if !p.HasTTY && len(outbound[p.PID]) > 0 && len(reasons) > 0 {
			reasons = append(reasons, ReasonSuspiciousNet)
		}
		if len(reasons) == 0 {
			continue
		}
		emit.Finding(build(env, p, reasons, sum, outbound[p.PID]))
	}
	return nil
}

// userInstalled excluye rutas típicas de software instalado fuera del gestor (no sospechoso
// por sí solo): /opt, /usr/local, /snap, home de usuarios con runtimes conocidos.
func userInstalled(exe string) bool {
	for _, p := range []string{"/opt/", "/usr/local/", "/snap/", "/var/lib/snapd/", "/var/lib/flatpak/", "/nix/store/", "/home/linuxbrew/"} {
		if strings.HasPrefix(exe, p) {
			return true
		}
	}
	return false
}

func isTemp(exe string) bool {
	for _, p := range tempPrefixes {
		if strings.HasPrefix(exe, p) {
			return true
		}
	}
	return reWinTemp.MatchString(exe)
}

func masquerade(name, lexe string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(lexe, `\`, "/")))
	n := strings.ToLower(name)
	for sys, legit := range systemNames {
		if n != sys && base != sys && editDistance(n, sys) > 2 && editDistance(base, sys) > 2 {
			continue
		}
		// Nombre igual o casi igual a uno del sistema: ¿la ruta es legítima?
		if len(legit) == 0 {
			// Hilos del kernel no tienen ejecutable: si hay exe con ese nombre es sospechoso.
			return lexe != ""
		}
		ok := false
		for _, l := range legit {
			if lexe == l {
				ok = true
			}
		}
		if !ok && (n == sys || base == sys || editDistance(base, sys) <= 2) {
			return true
		}
	}
	return false
}

// exactSystemName indica si el nombre coincide exactamente con uno del sistema.
func exactSystemName(name, lexe string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(lexe, `\`, "/")))
	_, a := systemNames[strings.ToLower(name)]
	_, b := systemNames[base]
	return a || b
}

func editDistance(a, b string) int {
	if a == b {
		return 0
	}
	if len(a) == 0 || len(b) == 0 || abs(len(a)-len(b)) > 2 || len(a) < 4 || len(b) < 4 {
		return 99
	}
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			c := 1
			if a[i-1] == b[j-1] {
				c = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+c)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func hashFile(env *detectors.Env, exe string) ([32]byte, bool) {
	var out [32]byte
	st, err := env.FS.Stat(exe)
	if err != nil || st.Size() > 100<<20 {
		return out, false
	}
	f, err := env.FS.Open(exe)
	if err != nil {
		return out, false
	}
	defer func() { _ = f.Close() }() // solo lectura
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return out, false
	}
	copy(out[:], h.Sum(nil))
	return out, true
}

// RedactCmdline trunca a 512 caracteres y oculta valores de argumentos sensibles.
func RedactCmdline(c string) string {
	c = reSecretArg.ReplaceAllStringFunc(c, func(m string) string {
		sm := reSecretArg.FindStringSubmatch(m)
		if sm[1] != "" {
			return sm[1] + "****"
		}
		return sm[3] + "****"
	})
	if r := []rune(c); len(r) > 512 {
		c = string(r[:511]) + "…"
	}
	return c
}

func severityFor(reasons []string) string {
	has := map[string]bool{}
	for _, r := range reasons {
		has[r] = true
	}
	switch {
	case has[ReasonIOC]:
		return rs.SeverityCritical
	case has[ReasonDeleted] && (has[ReasonTempPath] || has[ReasonSuspiciousNet]):
		return rs.SeverityCritical
	case has[ReasonMasquerade], has[ReasonDeleted], has[ReasonTempPath] && has[ReasonSuspiciousNet]:
		return rs.SeverityHigh
	case has[ReasonTempPath]:
		return rs.SeverityHigh
	case has[ReasonSuspiciousNet]:
		return rs.SeverityMedium
	}
	return rs.SeverityLow
}

var reasonText = map[string]string{
	ReasonUnpackaged: "binario sin paquete dueño", ReasonTempPath: "ejecutado desde ruta temporal",
	ReasonDeleted: "binario borrado del disco", ReasonMasquerade: "nombre que imita un proceso del sistema",
	ReasonIOC: "hash coincide con malware conocido", ReasonSuspiciousNet: "conexiones salientes inusuales sin terminal",
}

func build(env *detectors.Env, p detectors.Proc, reasons []string, sum string, conns []string) rs.Finding {
	ordered := make([]string, 0, len(reasons))
	for _, r := range reasonOrder {
		for _, x := range reasons {
			if x == r {
				ordered = append(ordered, r)
			}
		}
	}
	var texts []string
	for _, r := range ordered {
		texts = append(texts, reasonText[r])
	}
	ev := map[string]any{
		"pid": p.PID, "ppid": p.PPID, "exe_path": p.Exe, "cmdline": RedactCmdline(p.Cmdline),
		"user": p.User, "reasons": ordered,
	}
	if sum != "" {
		ev["sha256"] = sum
	}
	if len(conns) > 0 {
		ev["outbound"] = conns
	}
	sev := severityFor(ordered)
	return env.Build(findings.Spec{
		RuleID: ruleByReason[ordered[0]], Domain: rs.DomainProcesses, Category: "Proceso sospechoso",
		Title:           fmt.Sprintf("Proceso sospechoso: %s (pid %d): %s", p.Name, p.PID, strings.Join(texts, ", ")),
		Severity:        sev,
		EvidenceKey:     p.Exe + "|" + strings.Join(ordered, ","),
		Evidence:        ev,
		Exposure:        rs.ExposureUnknown,
		ProcessActive:   true,
		ConfirmedThreat: sev == rs.SeverityCritical,
		References:      []rs.Reference{{Type: "mitre", ID: "T1036"}},
	}, remediation.Vars{
		"PID": fmt.Sprint(p.PID), "Exe": p.Exe, "Name": p.Name, "Reasons": strings.Join(texts, ", "), "User": p.User,
	})
}
