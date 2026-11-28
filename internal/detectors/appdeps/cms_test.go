package appdeps

import "testing"

// TestCMSVersionExtraction (spec 011, US4 T025): la versión de un CMS se extrae de su archivo.
func TestCMSVersionExtraction(t *testing.T) {
	wp := cmsRules[0] // WordPress
	if v := cmsVersion(wp, "<?php\n$wp_version = '5.8.1';\n"); v != "5.8.1" {
		t.Fatalf("versión de WordPress = %q, esperaba 5.8.1", v)
	}
	if v := cmsVersion(wp, "<?php // sin versión\n"); v != "" {
		t.Fatalf("sin marcador de versión no debería extraer nada, got %q", v)
	}
	dr := cmsRules[1] // Drupal
	if v := cmsVersion(dr, "const VERSION = '9.3.0';"); v != "9.3.0" {
		t.Fatalf("versión de Drupal = %q, esperaba 9.3.0", v)
	}
}
