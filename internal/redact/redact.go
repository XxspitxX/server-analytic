// Package redact enmascara secretos en texto y en estructuras JSON. Comparte los patrones con
// el detector de secretos (internal/detectors/filesystem) para que el reporte, la comprobación
// en vivo y lo que se envía a la IA usen exactamente las mismas reglas (spec 008, FR-030;
// constitución I, "IA opcional", y VII). No tiene red ni escribe en disco.
package redact

import (
	"regexp"
	"strings"
)

// Pattern es un tipo de secreto: Re encuentra la línea y Group es el grupo con el valor.
type Pattern struct {
	Type  string
	Re    *regexp.Regexp
	Group int
}

// Patterns son los secretos que detecta el análisis (detector de secretos de archivos).
var Patterns = []Pattern{
	{"aws_access_key", regexp.MustCompile(`\b((?:AKIA|ASIA)[0-9A-Z]{16})\b`), 1},
	{"aws_secret_key", regexp.MustCompile(`(?i)aws_?secret_?access_?key\s*[:=]\s*["']?([A-Za-z0-9/+]{40})["']?`), 1},
	{"github_token", regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36,})\b`), 1},
	{"gitlab_token", regexp.MustCompile(`\b(glpat-[A-Za-z0-9_-]{20,})\b`), 1},
	{"slack_token", regexp.MustCompile(`\b(xox[baprs]-[A-Za-z0-9-]{10,})\b`), 1},
	{"google_api_key", regexp.MustCompile(`\b(AIza[0-9A-Za-z_-]{35})\b`), 1},
	{"stripe_key", regexp.MustCompile(`\b(sk_live_[0-9a-zA-Z]{24,})\b`), 1},
	{"db_url_credentials", regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^:\s/@]+:([^@\s/]{3,})@`), 1},
	// (?m): el detector de secretos aplica el patrón por línea (no cambia), y Mask lo aplica a
	// valores multilínea (evidencia, salida), donde ^/$ deben anclar por línea para no dejar
	// escapar un secreto en una línea interior hacia el reporte o la IA.
	{"password_assignment", regexp.MustCompile(`(?im)^\s*["']?[a-z0-9_.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)["']?\s*[:=]\s*["']?([^"'\s#]{4,})["']?\s*$`), 1},
}

// PEM encuentra el inicio de una llave privada.
var PEM = regexp.MustCompile(`-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----`)

// Placeholder reconoce valores que no son secretos reales.
var Placeholder = regexp.MustCompile(`(?i)^(changeme|change_me|example|xxx+|\*+|<.*>|\$\{.*\}|\$[A-Z_]+|%\(.*\)s|null|none|true|false|password|secret|your[_-].*|todo|redacted|\{\{.*\}\})$`)

// Prefix devuelve los primeros 4 caracteres (la única parte del secreto que se muestra).
func Prefix(v string) string {
	r := []rune(v)
	if len(r) <= 4 {
		return strings.Repeat("*", len(r))
	}
	return string(r[:4])
}

// Marca que reemplaza el resto del secreto. Mask es idempotente porque un valor ya enmascarado
// termina en esta marca y los patrones no la vuelven a tomar como secreto.
const mark = "…[oculto]"

// Patrones adicionales para texto libre (líneas de comando, variables, URLs).
var (
	// Asignaciones dentro de una línea: password=..., token: ..., api_key=...
	reInlineAssign = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token))(\s*[:=]\s*["']?)([^"'\s&,;]{4,})`)
	// Opciones de línea de comando: --password X, --password=X, --token X, --api-key X.
	reFlag = regexp.MustCompile(`(?i)(--?(?:password|passwd|pass|pwd|secret|token|api-?key|access-?token|auth-?token)(?:=|\s+))(["']?)([^"'\s]{3,})`)
	// -pSECRETO o -p SECRETO de mysql/psql/mysqldump/mariadb.
	reMySQL = regexp.MustCompile(`(?i)(\b(?:mysql|mysqldump|mariadb|mysqladmin)\b[^\n]*?\s-p)(\S{3,})`)
	// Cualquier URL con usuario y contraseña.
	reURLCreds = regexp.MustCompile(`\b([a-z][a-z0-9+.-]*://[^:\s/@]+:)([^@\s/]{3,})(@)`)
	// JWT.
	reJWT = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	// Encabezado y cierre de una llave privada PEM.
	rePEMBegin = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	rePEMEnd   = regexp.MustCompile(`-----END [A-Z ]*PRIVATE KEY-----`)
)

// maskedPEM es como queda una llave enmascarada.
const maskedPEM = "-----BEGIN PRIVATE KEY-----" + mark

// maskPEM enmascara cada bloque de llave privada por separado: desde cada encabezado hasta su
// cierre (o hasta el final si está cortado). Un encabezado ya enmascarado se salta, sin tocar
// lo que sigue (un segundo bloque real detrás también se enmascara).
func maskPEM(s string) string {
	var b strings.Builder
	for {
		loc := rePEMBegin.FindStringIndex(s)
		if loc == nil {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:loc[0]])
		rest := s[loc[1]:]
		if strings.HasPrefix(rest, mark) {
			b.WriteString(s[loc[0] : loc[1]+len(mark)])
			s = rest[len(mark):]
			continue
		}
		b.WriteString(maskedPEM)
		// El bloque termina en su cierre, o antes del siguiente encabezado, o al final.
		end := len(rest)
		if e := rePEMEnd.FindStringIndex(rest); e != nil {
			end = e[1]
		}
		if n := rePEMBegin.FindStringIndex(rest); n != nil && n[0] < end {
			end = n[0]
		}
		s = rest[end:]
	}
}

func hide(v string) string {
	if strings.HasSuffix(v, mark) || Placeholder.MatchString(v) {
		return v
	}
	return Prefix(v) + mark
}

// Mask devuelve s con los secretos reemplazados por su prefijo y una marca. No toca los
// valores de ejemplo (changeme, ${VAR}, <secret>).
func Mask(s string) string {
	if s == "" {
		return s
	}
	s = maskPEM(s)
	for _, p := range Patterns {
		s = replaceGroup(s, p.Re, p.Group)
	}
	s = reJWT.ReplaceAllStringFunc(s, hide)
	s = replaceGroup(s, reURLCreds, 2)
	s = replaceGroup(s, reInlineAssign, 3)
	s = replaceGroup(s, reFlag, 3)
	s = replaceGroup(s, reMySQL, 2)
	return s
}

// replaceGroup enmascara solo el grupo g de cada coincidencia de re.
func replaceGroup(s string, re *regexp.Regexp, g int) string {
	idx := re.FindAllStringSubmatchIndex(s, -1)
	if idx == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range idx {
		st, en := m[2*g], m[2*g+1]
		if st < 0 || st < last {
			continue
		}
		b.WriteString(s[last:st])
		b.WriteString(hide(s[st:en]))
		last = en
	}
	b.WriteString(s[last:])
	return b.String()
}

// MaskJSON recorre mapas, listas y textos (como los produce encoding/json) y enmascara cada
// texto. Devuelve una copia: no modifica v.
func MaskJSON(v any) any {
	switch t := v.(type) {
	case string:
		return Mask(t)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = MaskJSON(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = MaskJSON(x)
		}
		return out
	case []string:
		out := make([]string, len(t))
		for i, x := range t {
			out[i] = Mask(x)
		}
		return out
	default:
		return v
	}
}
