package ports

import (
	"testing"

	"server-analytic/internal/detectors"
	"server-analytic/internal/detectors/detectortest"
	"server-analytic/internal/platform"
	rs "server-analytic/pkg/reportschema"
)

func TestPorts(t *testing.T) {
	sys := detectortest.FakeSystem{
		Procs: []detectors.Proc{
			{PID: 812, Name: "redis-server", Exe: "/usr/bin/redis-server", User: "redis"},
			{PID: 900, Name: "sshd", Exe: "/usr/sbin/sshd", User: "root"},
			{PID: 950, Name: "myapp", Exe: "/opt/app/myapp", User: "app"},
			{PID: 960, Name: "postgres", Exe: "/usr/lib/postgresql/postgres", User: "postgres"},
		},
		Socks: []detectors.Socket{
			{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 6379, State: "LISTEN", PID: 812},
			{Proto: "tcp6", LocalAddr: "::", LocalPort: 22, State: "LISTEN", PID: 900},
			{Proto: "tcp", LocalAddr: "10.0.0.5", LocalPort: 8080, State: "LISTEN", PID: 950},
			{Proto: "tcp", LocalAddr: "127.0.0.1", LocalPort: 5432, State: "LISTEN", PID: 960},
			{Proto: "tcp", LocalAddr: "10.0.0.5", LocalPort: 22, RemoteAddr: "10.0.0.9", RemotePort: 50000, State: "ESTABLISHED", PID: 900},
		},
	}
	env := detectortest.Env(t, "../../../testdata/sysfs", platform.Host{}, nil, sys)
	r := detectortest.Run(t, Detector{}, env)
	if len(r.Findings) != 4 {
		t.Fatalf("hallazgos=%d %+v", len(r.Findings), r.Findings)
	}
	by := map[uint32]rs.Finding{}
	for _, f := range r.Findings {
		by[f.Evidence["port"].(uint32)] = f
	}
	if f := by[6379]; f.RuleID != RuleRiskyPort || f.Severity != rs.SeverityHigh || f.Exposure != rs.ExposureNetwork || f.Evidence["process_name"] != "redis-server" || f.Evidence["user"] != "redis" {
		t.Fatalf("redis: %+v", f)
	}
	if f := by[8080]; f.RuleID != RuleExposed || f.Severity != rs.SeverityMedium {
		t.Fatalf("8080: %+v", f)
	}
	if f := by[22]; f.Severity != rs.SeverityLow {
		t.Fatalf("ssh esperado: %+v", f)
	}
	if f := by[5432]; f.RuleID != RuleLocalListen || f.Severity != rs.SeverityInfo || f.Exposure != rs.ExposureLocalOnly {
		t.Fatalf("local: %+v", f)
	}
	for _, f := range r.Findings {
		if rs.SeverityRank(f.Severity) >= 2 && (f.Remediation == nil || f.Verification == nil) {
			t.Fatalf("medium+ sin remediación: %+v", f)
		}
	}
}

func TestFirewallBlocksLowersSeverity(t *testing.T) {
	f := build(detectortest.Env(t, "../../../testdata/sysfs", platform.Host{}, nil, nil),
		detectors.Socket{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 6379, State: "LISTEN"},
		detectors.Proc{Name: "redis-server"},
		Firewall{Known: true, Active: true, Allowed: map[uint32]bool{22: true}}, nil)
	if f.Severity != rs.SeverityMedium || f.Exposure != rs.ExposureLocalOnly || f.Evidence["firewall_allows"] != false {
		t.Fatalf("%+v", f)
	}
}

// TestExposureContext (spec 011, US1 T007/T008): el hallazgo de servicio expuesto trae el contexto
// de exposición — bind_interface, externally_reachable — y el firewall lo refleja (FR-001..FR-003).
func TestExposureContext(t *testing.T) {
	env := detectortest.Env(t, "../../../testdata/sysfs", platform.Host{}, nil, nil)

	// Expuesto en todas las interfaces, firewall desconocido → alcanzable.
	exp := build(env,
		detectors.Socket{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 6379, State: "LISTEN"},
		detectors.Proc{Name: "redis-server"}, Firewall{}, nil)
	if exp.Evidence["bind_interface"] != "all" {
		t.Errorf("bind_interface = %v, esperaba all", exp.Evidence["bind_interface"])
	}
	if exp.Evidence["externally_reachable"] != true {
		t.Errorf("externally_reachable = %v, esperaba true", exp.Evidence["externally_reachable"])
	}

	// Firewall bloquea el puerto → no alcanzable.
	blocked := build(env,
		detectors.Socket{Proto: "tcp", LocalAddr: "0.0.0.0", LocalPort: 6379, State: "LISTEN"},
		detectors.Proc{Name: "redis-server"},
		Firewall{Known: true, Active: true, Allowed: map[uint32]bool{22: true}}, nil)
	if blocked.Evidence["externally_reachable"] != false {
		t.Errorf("firewall bloquea: externally_reachable debería ser false, got %v", blocked.Evidence["externally_reachable"])
	}

	// Solo loopback → no alcanzable, interfaz loopback.
	lo := build(env,
		detectors.Socket{Proto: "tcp", LocalAddr: "127.0.0.1", LocalPort: 6379, State: "LISTEN"},
		detectors.Proc{Name: "redis-server"}, Firewall{}, nil)
	if lo.Evidence["bind_interface"] != "loopback" || lo.Evidence["externally_reachable"] != false {
		t.Errorf("loopback: bind=%v reachable=%v", lo.Evidence["bind_interface"], lo.Evidence["externally_reachable"])
	}
}
