package redact

import (
	"strings"
	"testing"
)

// Secretos de prueba: se arman por partes para que los escáneres de secretos no los tomen.
var (
	awsKey  = "AKIA" + "ABCDEFGHIJKLMNOP"
	awsSec  = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY"
	ghTok   = "ghp_" + strings.Repeat("a1B2", 9)
	glTok   = "glpat-" + "abcdefghij1234567890"
	slack   = "xoxb-" + "1234567890-abcdef"
	gKey    = "AIza" + strings.Repeat("x", 35)
	stripe  = "sk_live_" + strings.Repeat("9", 24)
	jwt     = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".SflKxwRJSMeKKF2QT4fwpMeJf36"
	pemBody = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
)

func TestMaskSecrets(t *testing.T) {
	cases := []struct{ in, secret string }{
		{"key " + awsKey + " end", awsKey},
		{"aws_secret_access_key = " + awsSec, awsSec},
		{"token " + ghTok, ghTok},
		{glTok, glTok},
		{slack, slack},
		{gKey, gKey},
		{stripe, stripe},
		{"postgres://app:hunter22pass@db/x", "hunter22pass"},
		{"https://user:s3cr3tpass@example.com/", "s3cr3tpass"},
		{"password=hunter2xyz", "hunter2xyz"},
		{"DB_PASSWORD: \"tops3cret\"", "tops3cret"},
		{"api_key=abcd1234efgh", "abcd1234efgh"},
		{"/usr/bin/app --password hunter2xyz --port 1", "hunter2xyz"},
		{"/usr/bin/app --password=hunter2xyz", "hunter2xyz"},
		{"/usr/bin/app --token abcdef123456", "abcdef123456"},
		{"mysql -u root -ps3cretpw db", "s3cretpw"},
		{"Authorization " + jwt, jwt},
		{"llave:\n" + pemBody + "\nfin", "MIIEowIBAAKCAQEA"},
	}
	for _, c := range cases {
		got := Mask(c.in)
		if strings.Contains(got, c.secret) {
			t.Errorf("Mask(%q) = %q: el secreto sigue visible", c.in, got)
		}
		if got == c.in {
			t.Errorf("Mask(%q) no cambió nada", c.in)
		}
		if Mask(got) != got {
			t.Errorf("Mask no es idempotente: %q → %q", got, Mask(got))
		}
	}
}

func TestMaskKeepsPrefixAndPlaceholders(t *testing.T) {
	got := Mask("token " + ghTok)
	if !strings.Contains(got, Prefix(ghTok)+mark) {
		t.Fatalf("debe conservar el prefijo como filesystem.Prefix: %q", got)
	}
	for _, s := range []string{"password=changeme", "password=${DB_PASS}", "api_key=<secret>", "texto normal sin secretos", "/usr/bin/ls -la /tmp"} {
		if Mask(s) != s {
			t.Errorf("Mask(%q) = %q: no debe tocar valores de ejemplo", s, Mask(s))
		}
	}
}

func TestMaskJSON(t *testing.T) {
	in := map[string]any{
		"cmdline": "/opt/x --password hunter2xyz",
		"list":    []any{"ok", awsKey, map[string]any{"deep": ghTok}},
		"n":       3.0,
		"strs":    []string{stripe},
	}
	out := MaskJSON(in).(map[string]any)
	all := out["cmdline"].(string) + out["list"].([]any)[1].(string) + out["list"].([]any)[2].(map[string]any)["deep"].(string) + out["strs"].([]string)[0]
	for _, s := range []string{"hunter2xyz", awsKey, ghTok, stripe} {
		if strings.Contains(all, s) {
			t.Errorf("MaskJSON dejó %q", s)
		}
	}
	if out["n"] != 3.0 || in["cmdline"] != "/opt/x --password hunter2xyz" {
		t.Fatal("MaskJSON debe copiar sin modificar la entrada")
	}
}

// Revisión de código: un bloque real detrás de uno ya enmascarado también se enmascara.
func TestMaskSecondPEMAfterMasked(t *testing.T) {
	in := "-----BEGIN PRIVATE KEY-----" + mark + "\ntexto\n" + pemBody + "\nfin"
	got := Mask(in)
	if strings.Contains(got, "MIIEowIBAAKCAQEA") {
		t.Fatalf("la segunda llave quedó visible: %q", got)
	}
	if !strings.HasSuffix(got, "fin") || !strings.Contains(got, "texto") || Mask(got) != got {
		t.Fatalf("el resto del texto se conserva y Mask es idempotente: %q", got)
	}
	two := pemBody + "\nmedio\n" + pemBody
	if g := Mask(two); strings.Contains(g, "MIIE") || !strings.Contains(g, "medio") {
		t.Fatalf("dos bloques: %q", g)
	}
	cut := "a " + "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEcortado"
	if g := Mask(cut); strings.Contains(g, "MIIEcortado") {
		t.Fatalf("bloque cortado: %q", g)
	}
}

// TestMaskMultilineSecret (code-review #2): un secreto en una línea INTERIOR de un valor multilínea
// debe enmascararse; antes ^...$ sin (?m) solo anclaba al inicio/fin del valor completo y lo dejaba
// escapar al reporte o a la IA.
func TestMaskMultilineSecret(t *testing.T) {
	in := "config:\n  host: db.local\n  password=a;bcd1234\n  port: 5432\n"
	out := Mask(in)
	if strings.Contains(out, "a;bcd1234") {
		t.Fatalf("el secreto de la línea interior no se enmascaró:\n%s", out)
	}
	// Las líneas sin secreto no se tocan.
	for _, keep := range []string{"host: db.local", "port: 5432"} {
		if !strings.Contains(out, keep) {
			t.Errorf("se perdió una línea sin secreto: %q\n%s", keep, out)
		}
	}
}
