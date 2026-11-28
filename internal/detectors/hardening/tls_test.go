package hardening

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"server-analytic/internal/detectors/detectortest"
	"server-analytic/internal/platform"
)

func makeCert(t *testing.T, notAfter time.Time, bits int) ([]byte, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ejemplo.test"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	cert, _ := x509.ParseCertificate(der)
	return pemBytes, cert
}

// TestTLSCertDetection (spec 011, US4 T024/T026): un certificado vencido se detecta por lectura de
// archivo (sin conectarse a ningún servicio); uno vigente y fuerte no genera hallazgo.
func TestTLSCertDetection(t *testing.T) {
	env := detectortest.Env(t, "../../../testdata/sysfs", platform.Host{OSFamily: "linux"}, nil, nil)
	now := time.Now()

	// Vencido → hallazgo de severidad alta.
	expiredPEM, _ := makeCert(t, now.Add(-24*time.Hour), 2048)
	fs := certFindings(env, "/etc/nginx/ssl/site.crt", expiredPEM, now)
	if len(fs) != 1 || fs[0].RuleID != RuleTLSExpired {
		t.Fatalf("certificado vencido debería producir SA-HARD-TLS-001: %+v", fs)
	}

	// Vigente y fuerte → sin hallazgo.
	okPEM, _ := makeCert(t, now.Add(365*24*time.Hour), 2048)
	if fs := certFindings(env, "/etc/nginx/ssl/ok.crt", okPEM, now); len(fs) != 0 {
		t.Fatalf("un certificado vigente y fuerte no debería generar hallazgo: %+v", fs)
	}

	// Clave débil (<2048) → hallazgo medio.
	weakPEM, _ := makeCert(t, now.Add(365*24*time.Hour), 1024)
	wf := certFindings(env, "/etc/ssl/weak.pem", weakPEM, now)
	if len(wf) != 1 || wf[0].RuleID != RuleTLSWeak {
		t.Fatalf("clave RSA débil debería producir SA-HARD-TLS-002: %+v", wf)
	}
}
