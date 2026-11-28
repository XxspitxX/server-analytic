package hardening

import (
	"context"
	"fmt"
	"regexp"

	"server-analytic/internal/detectors"
	"server-analytic/internal/findings"
	"server-analytic/internal/remediation"
	rs "server-analytic/pkg/reportschema"
)

// Clase de configuración de contenedores (spec 011, US4): detecta malas configuraciones por LECTURA
// de Dockerfiles y archivos compose. No ejecuta contenedores ni se conecta a Docker (Principio I).
const RuleContainerInsecure = "SA-HARD-CON-001"

var dockerfileGlobs = []string{
	"/opt/*/Dockerfile", "/srv/*/Dockerfile", "/root/Dockerfile", "/home/*/Dockerfile", "/home/*/*/Dockerfile",
}
var composeGlobs = []string{
	"/opt/*/docker-compose.yml", "/opt/*/compose.yaml", "/srv/*/docker-compose.yml",
	"/root/docker-compose.yml", "/home/*/docker-compose.yml", "/home/*/*/docker-compose.yml",
}

type conIssue struct {
	detail, severity string
}

var dockerfileRules = []struct {
	re   *regexp.Regexp
	desc string
	sev  string
}{
	{regexp.MustCompile(`(?mi)^\s*FROM\s+\S+:latest\b`), "FROM usa la etiqueta ':latest' (imagen no reproducible)", rs.SeverityLow},
	{regexp.MustCompile(`(?mi)^\s*ADD\s+https?://`), "ADD descarga desde una URL (riesgo de integridad; use COPY o verifique el hash)", rs.SeverityMedium},
	{regexp.MustCompile(`(?mi)^\s*(ENV|ARG)\s+\w*(PASSWORD|SECRET|TOKEN|APIKEY|API_KEY)\w*\s*=`), "secreto embebido en ENV/ARG del Dockerfile", rs.SeverityHigh},
}
var composeRules = []struct {
	re   *regexp.Regexp
	desc string
	sev  string
}{
	{regexp.MustCompile(`(?mi)^\s*privileged:\s*true\b`), "contenedor con 'privileged: true' (acceso casi total al host)", rs.SeverityHigh},
	{regexp.MustCompile(`(?mi)network_mode:\s*["']?host`), "contenedor con 'network_mode: host' (sin aislamiento de red)", rs.SeverityMedium},
	{regexp.MustCompile(`(?mi)/var/run/docker\.sock`), "monta /var/run/docker.sock (equivale a root en el host)", rs.SeverityHigh},
}

func dockerfileIssues(content string) []conIssue {
	var out []conIssue
	for _, r := range dockerfileRules {
		if r.re.MatchString(content) {
			out = append(out, conIssue{r.desc, r.sev})
		}
	}
	return out
}
func composeIssues(content string) []conIssue {
	var out []conIssue
	for _, r := range composeRules {
		if r.re.MatchString(content) {
			out = append(out, conIssue{r.desc, r.sev})
		}
	}
	return out
}

func scanContainers(ctx context.Context, env *detectors.Env, emit detectors.Emitter) {
	if env.FS == nil {
		return
	}
	scan := func(globs []string, issuesOf func(string) []conIssue) {
		seen := map[string]bool{}
		n := 0
		for _, g := range globs {
			for _, p := range env.FS.Glob(g) {
				if ctx.Err() != nil || n > 300 {
					return
				}
				if seen[p] {
					continue
				}
				seen[p] = true
				n++
				b, err := env.FS.ReadFileMax(p, 1<<20)
				if err != nil {
					continue
				}
				for _, is := range issuesOf(string(b)) {
					emit.Finding(conFinding(env, p, is))
				}
			}
		}
	}
	scan(dockerfileGlobs, dockerfileIssues)
	scan(composeGlobs, composeIssues)
}

func conFinding(env *detectors.Env, path string, is conIssue) rs.Finding {
	ev := map[string]any{"path": path, "issue": is.detail}
	rem, ver := guide(
		"Corrija la configuración en "+path+": evite 'privileged: true', fije una etiqueta de imagen concreta (no ':latest'), no embeba secretos en ENV/ARG, no monte /var/run/docker.sock y use un usuario sin privilegios.",
		"Revise el Dockerfile/compose tras el cambio y reconstruya/redeploye el contenedor.")
	return env.Build(findings.Spec{
		RuleID: RuleContainerInsecure, Domain: rs.DomainHardening, Category: "Configuración de contenedores",
		Title:    fmt.Sprintf("Contenedor mal configurado: %s (%s)", is.detail, path),
		Severity: is.severity, Exposure: rs.ExposureUnknown, Evidence: ev,
		EvidenceKey: RuleContainerInsecure + "|" + path + "|" + is.detail, Remediation: rem, Verification: ver,
		Risk: "Una mala configuración de contenedor (" + is.detail + ") puede dar a un atacante acceso al host o romper el aislamiento.",
	}, remediation.Vars{"Path": path})
}
