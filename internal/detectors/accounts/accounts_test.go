package accounts

import (
	"strings"
	"testing"

	"server-analytic/internal/detectors/detectortest"
	"server-analytic/internal/platform"
	rs "server-analytic/pkg/reportschema"
)

func kinds(fs []rs.Finding) map[string]rs.Finding {
	m := map[string]rs.Finding{}
	for _, f := range fs {
		m[f.Evidence["issue"].(string)+"|"+f.Evidence["account"].(string)] = f
	}
	return m
}

func TestLinuxAccounts(t *testing.T) {
	env := detectortest.Env(t, "../../../testdata/accounts", platform.Host{OSFamily: "linux", Distro: platform.Distro{ID: "debian", Family: "debian"}}, nil, nil)
	r := detectortest.Run(t, Detector{}, env)
	m := kinds(r.Findings)
	want := map[string]string{
		"uid0|toor": rs.SeverityCritical, "empty_password|bob": rs.SeverityHigh,
		"nopasswd_sudo|deploy": rs.SeverityMedium, "weak_key|bob": rs.SeverityMedium,
		"service_shell|www-data": rs.SeverityLow,
	}
	for k, sev := range want {
		f, ok := m[k]
		if !ok {
			t.Errorf("falta %s (hay %v)", k, keys(m))
			continue
		}
		if f.Severity != sev {
			t.Errorf("%s: %s want %s", k, f.Severity, sev)
		}
		if f.Remediation == nil || f.Remediation.Generic {
			t.Errorf("%s: remediación", k)
		}
	}
	if f := m["weak_key|bob"]; !strings.Contains(f.Evidence["detail"].(string), "1024") {
		t.Errorf("detalle llave: %v", f.Evidence["detail"])
	}
	n := 0
	for k := range m {
		if strings.HasPrefix(k, "weak_key") {
			n++
		}
	}
	if n != 1 {
		t.Error("solo la llave de 1024 bits es débil")
	}
	if _, ok := m["service_shell|root"]; ok {
		t.Error("root no es cuenta de servicio")
	}
}

func TestLinuxWithoutPrivileges(t *testing.T) {
	env := detectortest.Env(t, "../../../testdata/accounts", platform.Host{Privilege: rs.PrivilegeLimited}, nil, nil)
	// Simula /etc/shadow ilegible: se registra SkipCheck pero el dominio sigue.
	env.SkipCheck(rs.DomainAccounts, "/etc/shadow (contraseñas vacías)", "requiere privilegios de administrador")
	r := detectortest.Run(t, Detector{}, env)
	if len(r.Findings) == 0 || len(env.Skipped()) == 0 {
		t.Fatal("debe seguir analizando y registrar omisiones")
	}
}

func TestDarwinGuest(t *testing.T) {
	env := detectortest.Env(t, "../../../testdata/accounts-mac", platform.Host{OSFamily: "darwin"}, nil, nil)
	r := detectortest.Run(t, Detector{}, env)
	if f, ok := kinds(r.Findings)["guest_enabled|Guest"]; !ok || f.Remediation == nil || f.Remediation.Generic {
		t.Fatalf("%+v", r.Findings)
	}
	if got := parseDscl("GroupMembership: root alice bob\n"); len(got) != 3 || got[1] != "alice" {
		t.Fatalf("dscl: %v", got)
	}
}

func keys(m map[string]rs.Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestDefaultPasswordHash (spec 011, US2 T012/T015): se detecta por COMPARACIÓN EXACTA una cuenta
// con un hash de credencial por defecto conocido (lista embebida); NO hay intento de autenticación
// (el detector solo lee archivos). El hash nunca aparece en la evidencia (Principio VII).
func TestDefaultPasswordHash(t *testing.T) {
	// Unidad: isDefaultHash reconoce el ejemplo embebido y rechaza salados aleatorios/bloqueados.
	if !isDefaultHash("$6$saexample$0TESTHASHdefaultcredentialEXAMPLEonlyusedbyunittestsNOTREALxx/") {
		t.Fatal("el hash de ejemplo embebido debería reconocerse")
	}
	for _, neg := range []string{"$6$randomsalt$otrohashcualquiera", "", "*", "!", "x", "!locked"} {
		if isDefaultHash(neg) {
			t.Errorf("no debería reconocer %q como default", neg)
		}
	}
	// Detector: la cuenta 'appliance' del fixture con el hash de ejemplo se marca default_password.
	env := detectortest.Env(t, "../../../testdata/accounts", platform.Host{OSFamily: "linux", Distro: platform.Distro{ID: "debian", Family: "debian"}}, nil, nil)
	r := detectortest.Run(t, Detector{}, env)
	m := kinds(r.Findings)
	f, ok := m["default_password|appliance"]
	if !ok {
		t.Fatalf("no se detectó la credencial por defecto (hay %v)", keys(m))
	}
	if f.Severity != rs.SeverityCritical {
		t.Errorf("severidad = %s, esperaba critical", f.Severity)
	}
	// Principio VII: el hash no debe aparecer en el reporte renderizado del hallazgo.
	for _, v := range f.Evidence {
		if s, _ := v.(string); strings.Contains(s, "TESTHASHdefaultcredential") {
			t.Fatal("el hash nunca debe aparecer en la evidencia")
		}
	}
}
