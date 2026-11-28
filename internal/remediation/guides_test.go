package remediation

import (
	"strings"
	"testing"

	"server-analytic/internal/platform"
	rs "server-analytic/pkg/reportschema"
)

const chainYAML = `
- rule_id: SA-MAL-HASH-001
  variants:
    generic:
      steps:
        - description: "Genérica de la regla"
- guide: type/miner
  variants:
    linux:
      steps:
        - phase: verify
          description: "Verificar CPU"
        - phase: contain
          description: "Aislar"
        - phase: stop
          description: "Detener {{.PID}}"
          command: "sudo kill -9 {{.PID}}"
        - phase: entry
          description: "Revisar el proyecto {{.ProjectDir}}"
          command: "cd {{.ProjectDir}} && ls"
        - description: "Sin fase"
- guide: family/xmrig
  variants:
    windows:
      steps:
        - phase: contain
          description: "Solo Windows"
`

func linuxHost() platform.Host {
	return platform.Host{OSFamily: "linux", Distro: platform.Distro{Family: "debian", ID: "debian", Major: "12"}}
}

func TestRenderChainFallback(t *testing.T) {
	e, err := NewFromYAML([]byte(chainYAML))
	if err != nil {
		t.Fatal(err)
	}
	// family/xmrig no tiene variante para Linux → cae a type/miner.
	_, used, err := e.RenderChain([]string{"family/xmrig", "type/miner", "SA-MAL-HASH-001"}, linuxHost(), Vars{"PID": "42"})
	if err != nil || used != "type/miner" {
		t.Fatalf("used=%q err=%v", used, err)
	}
	// Una guía inexistente cae al rule_id.
	_, used, err = e.RenderChain([]string{"family/nope", "type/nope", "SA-MAL-HASH-001"}, linuxHost(), nil)
	if err != nil || used != "SA-MAL-HASH-001" {
		t.Fatalf("used=%q err=%v", used, err)
	}
	if _, _, err := e.RenderChain([]string{"type/nope"}, linuxHost(), nil); err == nil {
		t.Fatal("se esperaba error sin candidatas")
	}
	if !e.HasGuide("type/miner") || e.HasGuide("SA-MAL-HASH-001") || e.Has("type/miner") {
		t.Fatal("HasGuide/Has mezclan guías y reglas")
	}
}

func TestPhaseSortAndRenumber(t *testing.T) {
	e, _ := NewFromYAML([]byte(chainYAML))
	res, _, err := e.RenderChain([]string{"type/miner"}, linuxHost(), Vars{"PID": "42", "ProjectDir": "/srv/api"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for i, s := range res.Remediation.Steps {
		if s.Order != i+1 {
			t.Fatalf("Order no renumerado: %d en la posición %d", s.Order, i)
		}
		got = append(got, s.Phase)
	}
	want := []string{rs.PhaseContain, rs.PhaseStop, rs.PhaseEntry, rs.PhaseVerify, ""}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("orden de fases %v, se esperaba %v", got, want)
	}
}

func TestGuideCommandVarValidation(t *testing.T) {
	e, _ := NewFromYAML([]byte(chainYAML))
	res, _, _ := e.RenderChain([]string{"type/miner"}, linuxHost(), Vars{"PID": "1;id"})
	for _, s := range res.Remediation.Steps {
		switch s.Phase {
		case rs.PhaseStop:
			if s.Command != nil {
				t.Fatalf("PID malicioso no debe producir comando: %q", *s.Command)
			}
			if s.Notes == nil || *s.Notes != NoteUnsafeVar {
				t.Fatalf("nota esperada %q", NoteUnsafeVar)
			}
			if !strings.Contains(s.Description, "1;id") {
				t.Fatal("el valor debe quedar como texto en la descripción")
			}
		case rs.PhaseEntry:
			if s.Command != nil || s.Notes == nil || *s.Notes != NoteEmptyVar {
				t.Fatalf("ProjectDir vacío: comando=%v notas=%v", s.Command, s.Notes)
			}
		}
	}
	for _, bad := range []string{"$(id)", "1\nrm -rf /", "`id`"} {
		res, _, _ := e.RenderChain([]string{"type/miner"}, linuxHost(), Vars{"PID": bad, "ProjectDir": "/srv/x$(id)"})
		for _, s := range res.Remediation.Steps {
			if s.Command != nil {
				t.Fatalf("%q produjo comando %q", bad, *s.Command)
			}
		}
	}
}

func TestRejectsTemplateWithBothKeys(t *testing.T) {
	_, err := NewFromYAML([]byte(`
- rule_id: SA-X-Y-001
  guide: type/miner
  variants: {generic: {steps: [{description: x}]}}
`))
	if err == nil {
		t.Fatal("se esperaba error con rule_id y guide")
	}
	if _, err := NewFromYAML([]byte("- variants: {generic: {steps: [{description: x}]}}\n")); err == nil {
		t.Fatal("se esperaba error sin rule_id ni guide")
	}
	if _, err := NewFromYAML([]byte("- {guide: type/a, variants: {}}\n- {guide: type/a, variants: {}}\n")); err == nil {
		t.Fatal("se esperaba error por guía duplicada")
	}
}
