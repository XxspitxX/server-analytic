package hardening

import "testing"

// TestWebInsecureDirectives (spec 011, US4 T024): directivas inseguras de servidor web se detectan
// por lectura de la config (nunca conectándose al servidor).
func TestWebInsecureDirectives(t *testing.T) {
	nginxBad := "server_tokens on;\nssl_protocols TLSv1 TLSv1.2;\nautoindex on;\n"
	is := webIssues(nginxBad)
	if len(is) < 3 {
		t.Fatalf("esperaba >=3 directivas inseguras, got %d: %+v", len(is), is)
	}
	// Config segura → sin hallazgos.
	if got := webIssues("server_tokens off;\nssl_protocols TLSv1.2 TLSv1.3;\n"); len(got) != 0 {
		t.Fatalf("config segura no debería dar hallazgos: %+v", got)
	}
}

// TestContainerMisconfig (spec 011, US4 T024): malas configuraciones de contenedor se detectan por
// lectura de Dockerfile/compose (sin ejecutar ni conectarse a Docker).
func TestContainerMisconfig(t *testing.T) {
	if got := dockerfileIssues("FROM debian:latest\nADD https://x/y /y\nENV DB_PASSWORD=secreto\n"); len(got) != 3 {
		t.Fatalf("Dockerfile inseguro: esperaba 3 hallazgos, got %d: %+v", len(got), got)
	}
	if got := composeIssues("services:\n  app:\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"); len(got) != 2 {
		t.Fatalf("compose inseguro: esperaba 2 hallazgos, got %d: %+v", len(got), got)
	}
	// Dockerfile seguro → sin hallazgos.
	if got := dockerfileIssues("FROM debian:12\nCOPY . /app\nUSER app\n"); len(got) != 0 {
		t.Fatalf("Dockerfile seguro no debería dar hallazgos: %+v", got)
	}
}
