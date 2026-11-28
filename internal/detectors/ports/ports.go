// Package ports enumera los sockets en escucha, su proceso dueño y su exposición (FR-010).
// No abre sockets ni hace conexiones: lee las tablas del kernel (constitución, Principio I).
package ports

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"server-analytic/internal/detectors"
	"server-analytic/internal/findings"
	"server-analytic/internal/inventory"
	"server-analytic/internal/remediation"
	rs "server-analytic/pkg/reportschema"
)

// Reglas.
const (
	RuleExposed     = "SA-NET-EXP-001"
	RuleRiskyPort   = "SA-NET-EXP-002"
	RuleLocalListen = "SA-NET-LOC-001"
)

// riskyPorts son servicios que no deberían estar expuestos a la red.
var riskyPorts = map[uint32]string{
	21: "FTP", 23: "Telnet", 69: "TFTP", 111: "rpcbind", 135: "MS-RPC", 139: "NetBIOS", 445: "SMB",
	512: "rexec", 513: "rlogin", 514: "rsh", 1433: "SQL Server", 1521: "Oracle DB", 2049: "NFS",
	2375: "Docker API sin TLS", 2379: "etcd", 3306: "MySQL/MariaDB", 3389: "RDP", 5432: "PostgreSQL",
	5900: "VNC", 5984: "CouchDB", 6379: "Redis", 6443: "Kubernetes API", 8500: "Consul",
	9200: "Elasticsearch", 9300: "Elasticsearch", 10250: "Kubelet", 11211: "Memcached", 15672: "RabbitMQ admin",
	27017: "MongoDB", 50070: "Hadoop",
}

// expectedPorts son servicios que habitualmente se exponen a propósito.
var expectedPorts = map[uint32]bool{22: true, 25: true, 53: true, 80: true, 123: true, 443: true, 465: true, 587: true, 993: true, 995: true}

// Detector de puertos.
type Detector struct{}

// Domain implementa detectors.Detector.
func (Detector) Domain() string { return rs.DomainNetworkPorts }

// Applicable implementa detectors.Detector.
func (Detector) Applicable(env *detectors.Env) (bool, string) {
	return env.System != nil, "sin acceso a tablas de sockets"
}

// Run implementa detectors.Detector.
func (Detector) Run(ctx context.Context, env *detectors.Env, emit detectors.Emitter) error {
	socks, err := env.Sockets(ctx)
	if err != nil {
		return err
	}
	procs, _ := env.Procs(ctx)
	byPID := map[int32]detectors.Proc{}
	for _, p := range procs {
		byPID[p.PID] = p
	}
	if !env.Admin() {
		env.SkipCheck(rs.DomainNetworkPorts, "proceso dueño de sockets de otros usuarios", "requiere privilegios de administrador")
	}
	fw := detectFirewall(ctx, env)
	// spec 011 US1: inventario para resolver versión→CVE del servicio por su ejecutable (sin red).
	var inv *inventory.Result
	if env.Inventory != nil {
		inv, _ = env.Inventory.Get(ctx)
	}
	var listening []detectors.Socket
	for _, s := range socks {
		if s.State == "LISTEN" && isRealListener(s) {
			listening = append(listening, s)
		}
	}
	sort.Slice(listening, func(i, j int) bool {
		if listening[i].LocalPort != listening[j].LocalPort {
			return listening[i].LocalPort < listening[j].LocalPort
		}
		return listening[i].Proto < listening[j].Proto
	})
	total := len(listening)
	emit.Progress(0, &total)
	seen := map[string]bool{}
	for i, s := range listening {
		p := byPID[s.PID]
		key := fmt.Sprintf("%s|%d|%s|%v", s.Proto, s.LocalPort, p.Exe, detectors.IsLoopback(s.LocalAddr))
		if seen[key] {
			continue
		}
		seen[key] = true
		emit.Finding(build(env, s, p, fw, inv))
		emit.Progress(i+1, &total)
	}
	return nil
}

func build(env *detectors.Env, s detectors.Socket, p detectors.Proc, fw Firewall, inv *inventory.Result) rs.Finding {
	procName := p.Name
	if procName == "" && p.Exe != "" {
		procName = path.Base(p.Exe)
	}
	if procName == "" {
		procName = "desconocido"
	}
	addr := s.LocalAddr
	ev := map[string]any{
		"protocol": s.Proto, "address": addr, "port": s.LocalPort, "pid": s.PID,
		"process_name": procName, "exe_path": p.Exe, "user": p.User,
		"bind_interface": bindInterface(addr), // spec 011 US1 (FR-001)
	}
	// spec 011 US1 (FR-001): versión del servicio por inventario (sin sondear la red) y sus CVE.
	ver, eco, vulnIDs, vulnSev := serviceVuln(env, inv, p.Exe)
	if ver != "" {
		ev["service_version"] = ver
	}
	vars := remediation.Vars{
		"Port": strconv.Itoa(int(s.LocalPort)), "Proto": s.Proto[:3], "Process": procName,
		"Address": addr, "Exe": p.Exe, "PID": strconv.Itoa(int(s.PID)),
	}
	if detectors.IsLoopback(addr) {
		ev["externally_reachable"] = false // spec 011 US1 (FR-003): solo loopback, no alcanzable
		return env.Build(findings.Spec{
			RuleID: RuleLocalListen, Domain: rs.DomainNetworkPorts, Category: "Servicio local",
			Title:    fmt.Sprintf("Servicio local: %s en %s:%d/%s", procName, addr, s.LocalPort, s.Proto),
			Severity: rs.SeverityInfo, Exposure: rs.ExposureLocalOnly, Evidence: ev,
			EvidenceKey: fmt.Sprintf("%s|%d|%s", s.Proto, s.LocalPort, p.Exe),
			Risk:        "Servicio escuchando solo en loopback: no es accesible desde la red.",
		}, vars)
	}
	allows := fw.Allows(s.LocalPort)
	if allows != nil {
		ev["firewall_allows"] = *allows
	}
	// spec 011 US1 (FR-002/FR-003): alcanzable desde la red = expuesto y no bloqueado por el firewall.
	reachable := allows == nil || *allows
	ev["externally_reachable"] = reachable
	exposure := rs.ExposureNetwork
	rule, sev, cat := RuleExposed, rs.SeverityMedium, "Servicio expuesto"
	name, risky := riskyPorts[s.LocalPort]
	switch {
	case risky:
		rule, sev, cat = RuleRiskyPort, rs.SeverityHigh, "Puerto de riesgo expuesto"
	case expectedPorts[s.LocalPort]:
		sev = rs.SeverityLow
	}
	if allows != nil && !*allows {
		// El firewall bloquea el puerto: riesgo menor, pero sigue escuchando en todas las interfaces.
		exposure = rs.ExposureLocalOnly
		sev = lower(sev)
	}
	// spec 011 US1 (FR-001/FR-003): un servicio con versión vulnerable sube de severidad cuando
	// además es alcanzable; nunca baja. Los CVE se adjuntan al hallazgo.
	if len(vulnIDs) > 0 {
		ev["vulnerable_version"] = true
		if reachable && rs.SeverityRank(vulnSev) > rs.SeverityRank(sev) {
			sev = vulnSev
		}
	}
	title := fmt.Sprintf("Servicio expuesto: %s en %s:%d/%s", procName, addr, s.LocalPort, s.Proto)
	if risky {
		title = fmt.Sprintf("Puerto de riesgo expuesto (%s): %s en %s:%d/%s", name, procName, addr, s.LocalPort, s.Proto)
		vars["Service"] = name
	}
	f := env.Build(findings.Spec{
		RuleID: rule, Domain: rs.DomainNetworkPorts, Category: cat, Title: title, Severity: sev,
		Exposure: exposure, Evidence: ev, ProcessActive: true,
		EvidenceKey: fmt.Sprintf("%s|%d|%s", s.Proto, s.LocalPort, p.Exe),
	}, vars)
	if len(vulnIDs) > 0 {
		f.VulnIDs = vulnIDs
	}
	_ = eco
	return f
}

// bindInterface clasifica la interfaz de enlace para el contexto de exposición (spec 011 US1).
func bindInterface(addr string) string {
	if detectors.IsLoopback(addr) {
		return "loopback"
	}
	if addr == "0.0.0.0" || addr == "::" || addr == "*" || addr == "" {
		return "all"
	}
	return "specific"
}

// serviceVuln resuelve, por inventario (sin red), el paquete dueño del ejecutable del servicio,
// su versión, y las vulnerabilidades conocidas de esa versión en la base offline (spec 011 US1,
// FR-001). Devuelve versión, ecosistema, IDs de vulnerabilidad y la severidad máxima encontrada.
func serviceVuln(env *detectors.Env, inv *inventory.Result, exe string) (version, ecosystem string, vulnIDs []string, maxSev string) {
	if inv == nil || exe == "" {
		return "", "", nil, ""
	}
	pkg := inv.FileOwner[exe]
	if pkg == "" {
		return "", "", nil, ""
	}
	var comp *inventory.Component
	for i := range inv.OS {
		if inv.OS[i].Name == pkg {
			comp = &inv.OS[i]
			break
		}
	}
	if comp == nil {
		return "", "", nil, ""
	}
	version, ecosystem = comp.Version, comp.Ecosystem
	if env.DB == nil || ecosystem == "" {
		return version, ecosystem, nil, ""
	}
	matches, err := env.DB.Match(ecosystem, comp.Name, version)
	if err != nil {
		return version, ecosystem, nil, ""
	}
	maxSev = rs.SeverityInfo
	seen := map[string]bool{}
	for _, m := range matches {
		if m.ID != "" && !seen[m.ID] {
			seen[m.ID] = true
			vulnIDs = append(vulnIDs, m.ID)
		}
		if rs.SeverityRank(m.Severity) > rs.SeverityRank(maxSev) {
			maxSev = m.Severity
		}
	}
	return version, ecosystem, vulnIDs, maxSev
}

// isRealListener descarta sockets UDP de cliente: con dirección remota, en el rango de
// puertos efímeros (salvo en todas las interfaces) o unidos a un grupo multicast.
func isRealListener(s detectors.Socket) bool {
	if len(s.Proto) < 3 || s.Proto[:3] != "udp" {
		return true
	}
	if s.RemoteAddr != "" && s.RemoteAddr != "0.0.0.0" && s.RemoteAddr != "::" {
		return false
	}
	if strings.HasPrefix(s.LocalAddr, "224.") || strings.HasPrefix(s.LocalAddr, "239.") || strings.HasPrefix(strings.ToLower(s.LocalAddr), "ff0") {
		return false
	}
	// Los puertos UDP efímeros (>= 32768) son sockets de cliente (DNS, mDNS, QUIC...).
	return s.LocalPort < 32768
}

func lower(sev string) string {
	switch sev {
	case rs.SeverityCritical:
		return rs.SeverityHigh
	case rs.SeverityHigh:
		return rs.SeverityMedium
	case rs.SeverityMedium:
		return rs.SeverityLow
	}
	return rs.SeverityInfo
}
