package hardening

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"server-analytic/internal/detectors"
	"server-analytic/internal/findings"
	"server-analytic/internal/remediation"
	rs "server-analytic/pkg/reportschema"
)

// Clase de configuración de servidor web (spec 011, US4): detecta directivas inseguras conocidas por
// LECTURA de los archivos de configuración. Nunca se conecta al servidor (Principio I).
const RuleWebInsecure = "SA-HARD-WEB-001"

var webGlobs = []string{
	"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*",
	"/etc/apache2/apache2.conf", "/etc/apache2/conf-enabled/*.conf", "/etc/apache2/sites-enabled/*",
	"/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d/*.conf",
}

// webIssue es una directiva insegura detectada.
type webIssue struct {
	key, detail, severity string
}

var webRules = []struct {
	re   *regexp.Regexp
	key  string
	desc string
	sev  string
}{
	{regexp.MustCompile(`(?mi)ssl_protocols[^\n]*(SSLv3|TLSv1\.0|TLSv1\.1|TLSv1(\s|;|,|$))`), "tls_debil", "ssl_protocols habilita SSLv3/TLSv1.0/TLSv1.1 (protocolos obsoletos)", rs.SeverityHigh},
	{regexp.MustCompile(`(?mi)SSLProtocol[^\n]*(SSLv3|TLSv1\.0|TLSv1\.1|TLSv1(\s|;|,|$))`), "tls_debil", "SSLProtocol habilita SSLv3/TLSv1.0/TLSv1.1 (protocolos obsoletos)", rs.SeverityHigh},
	{regexp.MustCompile(`(?mi)^\s*server_tokens\s+on\b`), "banner", "server_tokens on revela la versión del servidor", rs.SeverityLow},
	{regexp.MustCompile(`(?mi)^\s*ServerTokens\s+Full\b`), "banner", "ServerTokens Full revela la versión y módulos del servidor", rs.SeverityLow},
	{regexp.MustCompile(`(?mi)^\s*ServerSignature\s+On\b`), "banner", "ServerSignature On revela la versión del servidor en las páginas de error", rs.SeverityLow},
	{regexp.MustCompile(`(?mi)^\s*autoindex\s+on\b`), "listado", "autoindex on expone el listado de directorios", rs.SeverityMedium},
	{regexp.MustCompile(`(?mi)^\s*Options\s+.*\bIndexes\b`), "listado", "Options Indexes expone el listado de directorios", rs.SeverityMedium},
}

func webIssues(content string) []webIssue {
	var out []webIssue
	seen := map[string]bool{}
	for _, r := range webRules {
		if r.re.MatchString(content) && !seen[r.key+r.desc] {
			seen[r.key+r.desc] = true
			out = append(out, webIssue{r.key, r.desc, r.sev})
		}
	}
	return out
}

// scanWeb busca configuraciones de servidor web inseguras.
func scanWeb(ctx context.Context, env *detectors.Env, emit detectors.Emitter) {
	if env.FS == nil {
		return
	}
	seen := map[string]bool{}
	n := 0
	for _, g := range webGlobs {
		for _, p := range env.FS.Glob(g) {
			if ctx.Err() != nil || n > 300 {
				return
			}
			if seen[p] {
				continue
			}
			seen[p] = true
			n++
			b, err := env.FS.ReadFileMax(p, 2<<20)
			if err != nil {
				continue
			}
			for _, is := range webIssues(string(b)) {
				emit.Finding(webFinding(env, p, is))
			}
		}
	}
}

func webFinding(env *detectors.Env, path string, is webIssue) rs.Finding {
	ev := map[string]any{"path": path, "issue": is.detail, "kind": is.key}
	rem, ver := guide(
		"Corrija la directiva insegura en "+path+" (use solo TLSv1.2/1.3, server_tokens off / ServerTokens Prod, desactive el listado de directorios) y recargue el servidor web.",
		"Revise la configuración del servidor web tras el cambio y recárguelo.")
	return env.Build(findings.Spec{
		RuleID: RuleWebInsecure, Domain: rs.DomainHardening, Category: "Configuración de servidor web",
		Title:    fmt.Sprintf("Configuración web insegura: %s (%s)", is.detail, path),
		Severity: is.severity, Exposure: rs.ExposureUnknown, Evidence: ev,
		EvidenceKey: RuleWebInsecure + "|" + path + "|" + is.key, Remediation: rem, Verification: ver,
		Risk: "Una directiva de servidor web insegura (" + is.detail + ") amplía la superficie de ataque o filtra información útil para un atacante.",
	}, remediation.Vars{"Path": path, "Detail": strings.SplitN(is.detail, " ", 2)[0]})
}
