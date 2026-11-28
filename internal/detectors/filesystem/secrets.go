package filesystem

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"server-analytic/internal/detectors"
	"server-analytic/internal/findings"
	"server-analytic/internal/redact"
	"server-analytic/internal/remediation"
	rs "server-analytic/pkg/reportschema"
)

// secretRules da regla y severidad a cada tipo de secreto de redact.Patterns (los patrones son
// compartidos con la consola para enmascarar lo que se envía a la IA, spec 008).
var secretRules = map[string]struct{ rule, sev string }{
	"aws_access_key":      {RuleToken, rs.SeverityHigh},
	"aws_secret_key":      {RuleToken, rs.SeverityHigh},
	"github_token":        {RuleToken, rs.SeverityHigh},
	"gitlab_token":        {RuleToken, rs.SeverityHigh},
	"slack_token":         {RuleToken, rs.SeverityHigh},
	"google_api_key":      {RuleToken, rs.SeverityMedium},
	"stripe_key":          {RuleToken, rs.SeverityHigh},
	"db_url_credentials":  {RulePassword, rs.SeverityMedium},
	"password_assignment": {RulePassword, rs.SeverityMedium},
}

// secretSkipDirs son directorios de dependencias, pruebas y ejemplos con secretos ficticios.
var secretSkipDirs = map[string]bool{"site-packages": true, "dist-packages": true, "vendor": true, "test": true, "tests": true,
	"testdata": true, "fixtures": true, "examples": true, "example": true, ".pyenv": true, ".nvm": true, ".rbenv": true, "pkg": false}

var (
	rePEM        = redact.PEM
	placeholders = redact.Placeholder
)

func candidateFile(name string) bool {
	l := strings.ToLower(name)
	if strings.HasPrefix(l, ".env") || l == "credentials" || l == ".git-credentials" || l == ".netrc" || l == ".pgpass" || l == ".my.cnf" ||
		l == "id_rsa" || l == "id_ecdsa" || l == "id_ed25519" || l == "id_dsa" || l == "wp-config.php" || l == "settings.py" || l == "database.yml" {
		return true
	}
	for _, ext := range []string{".env", ".ini", ".conf", ".cfg", ".yaml", ".yml", ".json", ".properties", ".toml", ".xml", ".pem", ".key", ".config", ".tfvars", ".sh"} {
		if strings.HasSuffix(l, ext) {
			return true
		}
	}
	return false
}

func scanSecrets(ctx context.Context, env *detectors.Env, skips []string, tick func()) []rs.Finding {
	var out []rs.Finding
	roots := []string{"/home", "/root", "/srv", "/var/www", "/opt", "/etc"}
	switch env.Host.OSFamily {
	case "windows":
		roots = []string{"/Users", "/inetpub", "/ProgramData"}
	case "darwin":
		roots = []string{"/Users", "/opt", "/etc", "/Library/WebServer"}
	}
	for _, root := range roots {
		if !env.FS.Exists(root) {
			continue
		}
		_ = env.FS.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return fs.SkipAll
			}
			if err != nil {
				return nil
			}
			if env.Excluded(p) {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if skipDir(p, d.Name(), skips) || secretSkipDirs[d.Name()] {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || !candidateFile(d.Name()) {
				return nil
			}
			if strings.HasPrefix(p, "/etc/ssl/") || strings.HasPrefix(p, "/etc/ssh/ssh_host_") {
				return nil // llaves de host/servicio: ubicación esperada y con permisos del sistema
			}
			tick()
			b, err := env.FS.ReadFileMax(p, 1<<20)
			if err != nil || bytes.IndexByte(b, 0) >= 0 {
				return nil
			}
			out = append(out, secretsIn(env, p, b)...)
			return nil
		})
	}
	return out
}

func secretsIn(env *detectors.Env, p string, b []byte) []rs.Finding {
	var out []rs.Finding
	seen := map[string]bool{}
	if m := rePEM.FindSubmatch(b); m != nil {
		typ := string(m[1])
		encrypted := strings.Contains(typ, "ENCRYPTED") || bytes.Contains(b, []byte("Proc-Type: 4,ENCRYPTED"))
		sev := rs.SeverityHigh
		if encrypted {
			sev = rs.SeverityLow
		}
		line := bytes.Count(b[:bytes.Index(b, m[0])], []byte("\n")) + 1
		out = append(out, secretFinding(env, p, "private_key", RulePrivKey, sev, line, "----", len(b), encrypted))
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	ln := 0
	for sc.Scan() {
		ln++
		text := sc.Text()
		for _, sp := range redact.Patterns {
			m := sp.Re.FindStringSubmatch(text)
			if m == nil {
				continue
			}
			val := m[sp.Group]
			if placeholders.MatchString(val) {
				continue
			}
			k := sp.Type + "|" + fmt.Sprint(ln)
			if seen[k] {
				continue
			}
			seen[k] = true
			sr := secretRules[sp.Type]
			out = append(out, secretFinding(env, p, sp.Type, sr.rule, sr.sev, ln, Prefix(val), len(val), false))
			break // un hallazgo por línea
		}
	}
	return out
}

// Prefix devuelve los primeros 4 caracteres (la única parte del secreto que se guarda).
func Prefix(v string) string { return redact.Prefix(v) }

var typeText = map[string]string{ // #nosec G101 -- nombres de tipos de secreto, no credenciales
	"private_key": "llave privada", "aws_access_key": "llave de acceso AWS", "aws_secret_key": "secreto de AWS",
	"github_token": "token de GitHub", "gitlab_token": "token de GitLab", "slack_token": "token de Slack",
	"google_api_key": "API key de Google", "stripe_key": "llave de Stripe", "db_url_credentials": "credenciales en URL de base de datos",
	"password_assignment": "contraseña o secreto en texto plano",
}

func secretFinding(env *detectors.Env, p, typ, rule, sev string, line int, prefix string, length int, encrypted bool) rs.Finding {
	desc := typeText[typ]
	if encrypted {
		desc += " (cifrada)"
	}
	return env.Build(findings.Spec{
		RuleID: rule, Domain: rs.DomainFilesystem, Category: "Secreto expuesto",
		Title:       fmt.Sprintf("Secreto expuesto (%s) en %s:%d", desc, p, line),
		Severity:    sev,
		EvidenceKey: p + "|" + typ + "|" + fmt.Sprint(line),
		Evidence: map[string]any{
			"path": p, "issue": "secret_exposed",
			"secret": map[string]any{"type": typ, "line": line, "prefix": prefix, "length": length},
		},
		Exposure: rs.ExposureNone,
	}, remediation.Vars{"Path": p, "Type": desc, "Line": fmt.Sprint(line), "Dir": path.Dir(p)})
}
