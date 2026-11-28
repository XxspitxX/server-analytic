package schema_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"server-analytic/internal/schemacheck"
)

func load(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/golden/report-minimal.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func validate(t *testing.T, m map[string]any) error {
	t.Helper()
	b, _ := json.Marshal(m)
	return schemacheck.ValidateReport(b)
}

func finding(m map[string]any) map[string]any {
	return m["findings"].([]any)[0].(map[string]any)
}

func TestGoldenMinimalIsValid(t *testing.T) {
	if err := validate(t, load(t)); err != nil {
		t.Fatalf("el golden debería ser válido: %v", err)
	}
}

func TestInvalidReports(t *testing.T) {
	cases := map[string]func(m map[string]any){
		"fingerprint no es hex de 64": func(m map[string]any) { finding(m)["fingerprint"] = "abc" },
		"título > 120 caracteres":     func(m map[string]any) { finding(m)["title"] = strings.Repeat("x", 121) },
		"medium sin remediación": func(m map[string]any) {
			f := finding(m)
			f["severity"] = "medium"
			delete(f, "remediation")
		},
		"dominio partial sin reason": func(m map[string]any) {
			d := m["domains"].([]any)[1].(map[string]any)
			d["status"] = "partial"
			d["reason"] = nil
		},
		"exit_code fuera de rango":     func(m map[string]any) { m["summary"].(map[string]any)["exit_code"] = 9 },
		"rule_id con formato inválido": func(m map[string]any) { finding(m)["rule_id"] = "VULN-1" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			m := load(t)
			mutate(m)
			if err := validate(t, m); err == nil {
				t.Fatalf("se esperaba error de validación")
			}
		})
	}
}

func TestEventSchema(t *testing.T) {
	good := `{"v":1,"seq":0,"ts":"2026-11-19T10:00:00Z","type":"progress","elapsed_ms":1000,"domains":{},"counts":{}}`
	if err := schemacheck.ValidateEvent([]byte(good)); err != nil {
		t.Fatalf("evento válido rechazado: %v", err)
	}
	bad := `{"v":1,"seq":0,"ts":"2026-11-19T10:00:00Z","type":"finding"}`
	if err := schemacheck.ValidateEvent([]byte(bad)); err == nil {
		t.Fatal("evento finding sin 'finding' debería fallar")
	}
}

func TestGoldenFixPlanIsValid(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/golden/report-fixplan.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := schemacheck.ValidateReport(raw); err != nil {
		t.Fatalf("el golden con fix_plan debería ser válido: %v", err)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	fixes := m["fix_plan"].(map[string]any)["fixes"].([]any)
	bad := map[string]func(f map[string]any){
		"id con formato inválido":            func(f map[string]any) { f["id"] = "FIX-12" },
		"sin fingerprints":                   func(f map[string]any) { f["fingerprints"] = []any{} },
		"no aplicable sin guide_only_reason": func(f map[string]any) { f["applyable"] = false; delete(f, "guide_only_reason") },
		"aplicable con fix_command vacío":    func(f map[string]any) { f["fix_command"] = "" },
		"acción desconocida":                 func(f map[string]any) { f["action"] = "rm_rf" },
	}
	for name, mutate := range bad {
		t.Run(name, func(t *testing.T) {
			var c map[string]any
			_ = json.Unmarshal(raw, &c)
			f := c["fix_plan"].(map[string]any)["fixes"].([]any)[0].(map[string]any)
			mutate(f)
			b, _ := json.Marshal(c)
			if schemacheck.ValidateReport(b) == nil {
				t.Fatal("debería ser inválido")
			}
		})
	}
	_ = fixes
}

// Spec 006: reportes 1.2.0 con malware_intel (contracts/report-malware-intel.md).
func TestGoldenMalwareIntelIsValid(t *testing.T) {
	for _, name := range []string{"report-malware-update.json", "report-malware-noaction.json"} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile("../../testdata/golden/" + name)
			if err != nil {
				t.Fatal(err)
			}
			if err := schemacheck.ValidateReport(raw); err != nil {
				t.Fatalf("debería ser válido: %v", err)
			}
			var m map[string]any
			_ = json.Unmarshal(raw, &m)
			bad := map[string]func(mi map[string]any){
				"veredicto desconocido": func(mi map[string]any) { mi["verdict"] = "delete" },
				"tipo desconocido":      func(mi map[string]any) { mi["type"] = "virus" },
				"confianza inválida":    func(mi map[string]any) { mi["confidence"] = "maybe" },
			}
			for bn, mutate := range bad {
				var c map[string]any
				_ = json.Unmarshal(raw, &c)
				mutate(finding(c)["malware_intel"].(map[string]any))
				b, _ := json.Marshal(c)
				if schemacheck.ValidateReport(b) == nil {
					t.Fatalf("%s: debería ser inválido", bn)
				}
			}
		})
	}
}

// Spec 009: esquema 1.5.0 con la reconciliación incremental (status, first_seen, resolved_at,
// last_checked por hallazgo) y el bloque progress_history. Todos aditivos y opcionales.
func TestIncrementalRescanFields(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/golden/report-fixplan.json")
	if err != nil {
		t.Fatal(err)
	}
	// Un reporte 1.4.0 (sin los campos 1.5.0) sigue siendo válido: el cambio es aditivo.
	if err := schemacheck.ValidateReport(raw); err != nil {
		t.Fatalf("un reporte anterior (sin campos 1.5.0) debería seguir siendo válido: %v", err)
	}

	with := func(mutate func(m map[string]any)) []byte {
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		m["schema_version"] = "1.5.0"
		mutate(m)
		b, _ := json.Marshal(m)
		return b
	}

	// Campos de estado válidos en un hallazgo + progress_history válido.
	good := with(func(m map[string]any) {
		f := finding(m)
		f["status"] = "regressed"
		f["first_seen"] = "2026-11-20T10:00:00Z"
		f["resolved_at"] = nil
		f["last_checked"] = "2026-11-25T10:00:00Z"
		m["progress_history"] = []any{
			map[string]any{
				"at": "2026-11-25T10:00:00Z", "open": 3, "resolved": 2, "new": 1, "regressed": 1,
				"transitions": []any{
					map[string]any{"finding_id": "abc", "from": "resolved", "to": "regressed"},
				},
			},
		}
	})
	if err := schemacheck.ValidateReport(good); err != nil {
		t.Fatalf("1.5.0 con status y progress_history debería ser válido: %v", err)
	}

	bad := map[string]func(m map[string]any){
		"status fuera del conjunto cerrado": func(m map[string]any) { finding(m)["status"] = "reopened" },
		"punto de progreso sin regressed": func(m map[string]any) {
			m["progress_history"] = []any{map[string]any{"at": "2026-11-25T10:00:00Z", "open": 1, "resolved": 0, "new": 0}}
		},
		"transición 'to' desconocida": func(m map[string]any) {
			m["progress_history"] = []any{map[string]any{
				"at": "2026-11-25T10:00:00Z", "open": 1, "resolved": 0, "new": 0, "regressed": 0,
				"transitions": []any{map[string]any{"finding_id": "x", "from": "still_open", "to": "zombie"}},
			}}
		},
	}
	for name, mutate := range bad {
		t.Run(name, func(t *testing.T) {
			if schemacheck.ValidateReport(with(mutate)) == nil {
				t.Fatalf("%s: debería ser inválido", name)
			}
		})
	}
}

// Spec 011: esquema 1.6.0 con el bloque attack_paths (aditivo y opcional).
func TestAttackPathsSchema(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/golden/report-fixplan.json")
	if err != nil {
		t.Fatal(err)
	}
	// Un reporte anterior (sin attack_paths) sigue siendo válido: aditivo.
	if err := schemacheck.ValidateReport(raw); err != nil {
		t.Fatalf("un reporte sin attack_paths debería seguir siendo válido: %v", err)
	}
	fp := func(m map[string]any) string { return finding(m)["fingerprint"].(string) }
	with := func(mutate func(m map[string]any, path map[string]any)) []byte {
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		m["schema_version"] = "1.6.0"
		path := map[string]any{
			"id": "SA-PATH-001", "title": "Entrada por servicio expuesto vulnerable", "severity": "critical",
			"why": "servicio expuesto + versión vulnerable + firewall abierto", "finding_fingerprints": []any{fp(m)},
			"conditions_met": true,
		}
		mutate(m, path)
		m["attack_paths"] = []any{path}
		b, _ := json.Marshal(m)
		return b
	}
	if err := schemacheck.ValidateReport(with(func(m map[string]any, p map[string]any) {})); err != nil {
		t.Fatalf("1.6.0 con attack_paths válido rechazado: %v", err)
	}
	bad := map[string]func(m map[string]any, p map[string]any){
		"id inválido":           func(m map[string]any, p map[string]any) { p["id"] = "PATH-1" },
		"severidad desconocida": func(m map[string]any, p map[string]any) { p["severity"] = "boom" },
		"sin fingerprints":      func(m map[string]any, p map[string]any) { p["finding_fingerprints"] = []any{} },
	}
	for name, mutate := range bad {
		t.Run(name, func(t *testing.T) {
			if schemacheck.ValidateReport(with(mutate)) == nil {
				t.Fatalf("%s: debería ser inválido", name)
			}
		})
	}
}

func TestPhaseEnum(t *testing.T) {
	raw, _ := os.ReadFile("../../testdata/golden/report-malware-update.json")
	var c map[string]any
	_ = json.Unmarshal(raw, &c)
	step := finding(c)["remediation"].(map[string]any)["steps"].([]any)[0].(map[string]any)
	step["phase"] = "explode"
	b, _ := json.Marshal(c)
	if schemacheck.ValidateReport(b) == nil {
		t.Fatal("fase desconocida debería ser inválida")
	}
}

// Spec 007: esquema 1.3.0 con origen, dueño y entorno de las dependencias (campos opcionales).
func TestDepOriginFields(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/golden/report-fixplan.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := schemacheck.ValidateReport(raw); err != nil {
		t.Fatalf("un reporte anterior (sin campos 1.3.0) sigue siendo válido: %v", err)
	}
	with := func(c map[string]any) []byte {
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		m["schema_version"] = "1.3.0"
		m["components_with_vulns"] = []any{c}
		f := m["fix_plan"].(map[string]any)["fixes"].([]any)[0].(map[string]any)
		f["to_version_dev"] = true
		b, _ := json.Marshal(m)
		return b
	}
	ok := map[string]any{"name": "sa-demo-py", "version": "1.0.0", "ecosystem": "PyPI", "source": "app",
		"origin": "installed", "direct": nil, "project_dir": "/home/u/proj", "test_fixture": false,
		"owner": map[string]any{"kind": "vendor", "name": "DemoCLI", "dir": "/home/u/.local/share/DemoCLI"},
		"env":   map[string]any{"kind": "venv", "root": "/home/u/proj/.venv", "interpreter": "/home/u/proj/.venv/bin/python", "scope": "user"}}
	if err := schemacheck.ValidateReport(with(ok)); err != nil {
		t.Fatalf("1.3.0 con origen, dueño y entorno debería ser válido: %v", err)
	}
	for name, mutate := range map[string]func(c map[string]any){
		"origen desconocido": func(c map[string]any) { c["origin"] = "magic" },
		"dueño sin kind":     func(c map[string]any) { c["owner"] = map[string]any{"name": "x"} },
		"entorno sin scope":  func(c map[string]any) { c["env"] = map[string]any{"kind": "venv", "root": "/x"} },
		"kind de entorno":    func(c map[string]any) { c["env"].(map[string]any)["kind"] = "docker" },
	} {
		c := map[string]any{}
		b, _ := json.Marshal(ok)
		_ = json.Unmarshal(b, &c)
		mutate(c)
		if schemacheck.ValidateReport(with(c)) == nil {
			t.Fatalf("%s: debería ser inválido", name)
		}
	}
}

// Spec 008: esquema 1.4.0 con las marcas del operador (evidence.operator_mark y
// operator_mark_expired, opcionales).
func TestOperatorMarkFields(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/golden/report-fixplan.json")
	if err != nil {
		t.Fatal(err)
	}
	with := func(key string, v map[string]any) []byte {
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		m["schema_version"] = "1.4.0"
		f := m["findings"].([]any)[0].(map[string]any)
		f["evidence"].(map[string]any)[key] = v
		b, _ := json.Marshal(m)
		return b
	}
	mark := map[string]any{"kind": "false_positive", "reason": "binario propio del equipo", "by": "ana", "at": "2026-11-24T10:00:00Z"}
	if err := schemacheck.ValidateReport(with("operator_mark", mark)); err != nil {
		t.Fatalf("operator_mark válido rechazado: %v", err)
	}
	exp := map[string]any{"kind": "accepted", "reason": "riesgo aceptado", "by": "ana", "at": "2026-11-24T10:00:00Z", "sha256_marked": strings.Repeat("a", 64)}
	if err := schemacheck.ValidateReport(with("operator_mark_expired", exp)); err != nil {
		t.Fatalf("operator_mark_expired válido rechazado: %v", err)
	}
	bad := map[string]any{"kind": "ignore", "reason": "x", "by": "ana", "at": "t"}
	if err := schemacheck.ValidateReport(with("operator_mark", bad)); err == nil {
		t.Fatal("una marca con tipo y motivo inválidos debería rechazarse")
	}
}

// Spec 012: esquema 1.7.0 con confianza + evidencia (finding) y fix_availability (fix). Aditivo.
func TestVerificationFields(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/golden/report-fixplan.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := schemacheck.ValidateReport(raw); err != nil {
		t.Fatalf("un reporte sin campos 1.7.0 debería seguir siendo válido: %v", err)
	}
	// Finding con confidence + evidence_signals válidos.
	good := func() []byte {
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		m["schema_version"] = "1.7.0"
		f := finding(m)
		f["confidence"] = "confirmed"
		f["evidence_signals"] = []any{map[string]any{"kind": "malware_hash", "source": "malwarebazaar", "strength": "strong"}}
		fx := m["fix_plan"].(map[string]any)["fixes"].([]any)[0].(map[string]any)
		fx["fix_availability"] = "no_fix_data"
		b, _ := json.Marshal(m)
		return b
	}
	if err := schemacheck.ValidateReport(good()); err != nil {
		t.Fatalf("1.7.0 con confidence/evidence/fix_availability válido rechazado: %v", err)
	}
	bad := map[string]func(m map[string]any){
		"confidence fuera del conjunto": func(m map[string]any) { m["schema_version"] = "1.7.0"; finding(m)["confidence"] = "maybe" },
		"strength desconocida":          func(m map[string]any) { m["schema_version"] = "1.7.0"; finding(m)["evidence_signals"] = []any{map[string]any{"kind": "x", "source": "y", "strength": "medium"}} },
		"fix_availability inválido":     func(m map[string]any) { m["schema_version"] = "1.7.0"; m["fix_plan"].(map[string]any)["fixes"].([]any)[0].(map[string]any)["fix_availability"] = "maybe" },
	}
	for name, mutate := range bad {
		t.Run(name, func(t *testing.T) {
			var m map[string]any
			_ = json.Unmarshal(raw, &m)
			mutate(m)
			b, _ := json.Marshal(m)
			if schemacheck.ValidateReport(b) == nil {
				t.Fatalf("%s: debería ser inválido", name)
			}
		})
	}
}

// TestSchema1_8_0Fields (spec 013, T005): valida los campos aditivos 1.8.0 (consolidación,
// supresión, exclusiones) y que el golden 1.7.0 sin ellos siga siendo válido.
func TestSchema1_8_0Fields(t *testing.T) {
	m := load(t)
	m["schema_version"] = "1.8.0"
	m["exclusions_applied"] = []any{map[string]any{"pattern": "~/.claude/file-history", "reason": "snapshots de desarrollo", "count": 59}}
	m["trust_baseline_version"] = "2026.11"
	f := finding(m)
	f["affected_locations"] = []any{"/a/x", "/b/x"}
	f["affected_count"] = 2
	f["suppressed"] = true
	f["suppression_evidence"] = []any{map[string]any{"kind": "signature_valid", "source": "authenticode", "strength": "strong"}}
	if err := validate(t, m); err != nil {
		t.Fatalf("1.8.0 con campos nuevos válido rechazado: %v", err)
	}
	for name, mut := range map[string]func(map[string]any){
		"affected_count < 1":       func(m map[string]any) { finding(m)["affected_locations"] = []any{"x"}; finding(m)["affected_count"] = 0 },
		"suppression strength mala": func(m map[string]any) { finding(m)["suppression_evidence"] = []any{map[string]any{"kind": "x", "source": "y", "strength": "medium"}} },
		"exclusion sin reason":      func(m map[string]any) { m["exclusions_applied"] = []any{map[string]any{"pattern": "x"}} },
	} {
		bad := load(t)
		mut(bad)
		if err := validate(t, bad); err == nil {
			t.Errorf("%s: debería rechazarse", name)
		}
	}
}
