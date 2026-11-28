package malintel

import (
	"testing"
	"unicode/utf8"

	rs "server-analytic/pkg/reportschema"
)

func TestEveryTypeHasLabelAndDescription(t *testing.T) {
	for _, ty := range rs.MalwareTypes {
		ti, ok := typeInfo[ty]
		if !ok || ti.Label == "" || ti.Description == "" || ti.Risk == "" {
			t.Errorf("%s: falta etiqueta, descripción o riesgo", ty)
		}
		for _, s := range []string{ti.Description, ti.Entry, ti.Persistence, ti.Risk} {
			if utf8.RuneCountInString(s) > 600 {
				t.Errorf("%s: texto de más de 600 caracteres", ty)
			}
		}
	}
	if Label("nope") != "Tipo desconocido" {
		t.Fatal("un tipo desconocido cae a unknown")
	}
}

func TestHeuristicType(t *testing.T) {
	cases := map[string]string{
		"webshell_eval_decode":      rs.MalwareWebshell,
		"reverse_shell_bash":        rs.MalwareBackdoor,
		"cryptominer_pool":          rs.MalwareMiner,
		"dropper_curl_sh":           rs.MalwareBackdoor,
		"packed_executable_in_temp": rs.MalwareUnknown,
	}
	for in, want := range cases {
		if got := HeuristicType(in); got != want {
			t.Errorf("%s → %s, se esperaba %s", in, got, want)
		}
	}
}
