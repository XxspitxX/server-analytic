package hardening

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"time"

	"server-analytic/internal/detectors"
	"server-analytic/internal/findings"
	"server-analytic/internal/remediation"
	rs "server-analytic/pkg/reportschema"
)

// Clase TLS/certificados (spec 011, US4): detecta por LECTURA de archivos certificados vencidos o
// con algoritmos/claves débiles. Nunca se conecta a un servicio (Principio I).
const (
	RuleTLSExpired = "SA-HARD-TLS-001"
	RuleTLSWeak    = "SA-HARD-TLS-002"
)

// certGlobs son ubicaciones comunes de certificados TLS (acotadas).
var certGlobs = []string{
	"/etc/ssl/*.crt", "/etc/ssl/*.pem", "/etc/ssl/private/*.pem",
	"/etc/pki/tls/certs/*.crt", "/etc/pki/tls/certs/*.pem",
	"/etc/nginx/*.crt", "/etc/nginx/*.pem", "/etc/nginx/ssl/*.crt", "/etc/nginx/ssl/*.pem",
	"/etc/apache2/ssl/*.crt", "/etc/apache2/ssl/*.pem", "/etc/httpd/ssl/*.crt",
}

// scanTLS busca certificados en rutas comunes y emite hallazgos por certificados vencidos o débiles.
func scanTLS(ctx context.Context, env *detectors.Env, emit detectors.Emitter) {
	if env.FS == nil {
		return
	}
	now := time.Now()
	seen := map[string]bool{}
	n := 0
	for _, g := range certGlobs {
		for _, p := range env.FS.Glob(g) {
			if ctx.Err() != nil || n > 500 {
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
			for _, f := range certFindings(env, p, b, now) {
				emit.Finding(f)
			}
		}
	}
}

// certFindings parsea los bloques PEM de un archivo y evalúa cada certificado (puro, testeable).
func certFindings(env *detectors.Env, path string, data []byte, now time.Time) []rs.Finding {
	var out []rs.Finding
	rest := data
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			continue
		}
		if expired, why := evalCert(cert, now); why != "" {
			out = append(out, certFinding(env, path, cert, expired, why))
		}
	}
	return out
}

// evalCert devuelve (expired, motivo) si el certificado tiene un problema; motivo vacío = sano.
func evalCert(cert *x509.Certificate, now time.Time) (expired bool, why string) {
	if now.After(cert.NotAfter) {
		return true, fmt.Sprintf("vencido el %s", cert.NotAfter.Format("2006-01-02"))
	}
	switch cert.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return false, "firmado con un algoritmo débil (" + cert.SignatureAlgorithm.String() + ")"
	}
	if pk, ok := cert.PublicKey.(*rsa.PublicKey); ok && pk.N.BitLen() < 2048 {
		return false, fmt.Sprintf("clave RSA débil (%d bits)", pk.N.BitLen())
	}
	return false, ""
}

// guide arma una remediación genérica (un paso) y su verificación para las clases nuevas (FR-011):
// el esquema exige remediación con ≥1 paso y verificación en hallazgos de severidad Media o mayor.
func guide(step, verify string) (*rs.Remediation, *rs.Verification) {
	return &rs.Remediation{Generic: true, Steps: []rs.RemediationStep{{Order: 1, Description: step}}},
		&rs.Verification{Description: verify}
}

func certFinding(env *detectors.Env, path string, cert *x509.Certificate, expired bool, why string) rs.Finding {
	rule, sev := RuleTLSWeak, rs.SeverityMedium
	if expired {
		rule, sev = RuleTLSExpired, rs.SeverityHigh
	}
	ev := map[string]any{
		"path": path, "subject": cert.Subject.CommonName,
		"not_after": cert.NotAfter.Format(time.RFC3339), "issue": why,
		"signature_algorithm": cert.SignatureAlgorithm.String(),
	}
	rem, ver := guide(
		"Renueve o reemplace el certificado por uno vigente, con clave RSA ≥ 2048 bits (o ECDSA) y firma SHA-256+. Reinicie el servicio que lo usa.",
		"Confirme la vigencia y el algoritmo del certificado: openssl x509 -in "+path+" -noout -enddate -text | grep -E 'Not After|Signature Algorithm|Public-Key'")
	return env.Build(findings.Spec{
		RuleID: rule, Domain: rs.DomainHardening, Category: "TLS/Certificados",
		Title:       fmt.Sprintf("Certificado TLS %s: %s", why, path),
		Severity:    sev, Exposure: rs.ExposureUnknown, Evidence: ev,
		EvidenceKey: rule + "|" + path, Remediation: rem, Verification: ver,
		Risk: "Un certificado " + why + " debilita la confianza y el cifrado de los servicios que lo usan; renuévelo o reemplácelo.",
	}, remediation.Vars{"Path": path})
}
