package inventory

import (
	"context"
	"testing"

	"server-analytic/internal/sysfs"
)

func TestAppEcosystems(t *testing.T) {
	res, _ := Collect(context.Background(), sysfs.Dir("../../testdata/appdeps"), Options{SkipOS: true, AppRoots: []string{"/srv", "/usr/local"}})
	want := map[string]string{ // nombre → ecosistema|versión
		"lodash":                              "npm|4.17.20",
		"minimist":                            "npm|1.2.5",
		"@babel/traverse":                     "npm|7.22.0",
		"flask":                               "PyPI|2.0.1",
		"django":                              "PyPI|3.2.0",
		"jinja2":                              "PyPI|2.11.2",
		"urllib3":                             "PyPI|1.26.4",
		"requests":                            "PyPI|2.25.0",
		"org.apache.logging.log4j:log4j-core": "Maven|2.14.1",
		"com.fasterxml.jackson.core:jackson-databind": "Maven|2.9.10",
		"nokogiri":          "RubyGems|1.10.4",
		"rack":              "RubyGems|2.0.7",
		"guzzlehttp/guzzle": "Packagist|6.5.5",
		"Newtonsoft.Json":   "NuGet|12.0.1",
		"smallvec":          "crates.io|1.6.0",
	}
	got := map[string]string{}
	for _, c := range res.App {
		got[c.Name] = c.Ecosystem + "|" + c.Version
	}
	for n, w := range want {
		if got[n] != w {
			t.Errorf("%s: got %q want %q", n, got[n], w)
		}
	}
	if _, ok := got["evil"]; ok {
		t.Error("no debe recorrer node_modules")
	}
	if _, ok := got["y"]; ok {
		t.Error("versiones por propiedad no deben reportarse")
	}
}

func TestGoBinary(t *testing.T) {
	// El propio binario de test es un binario Go con buildinfo.
	cs := parseGoBinaryReal(t)
	if len(cs) == 0 || cs[0].Name != "stdlib" || cs[0].Ecosystem != "Go" {
		t.Fatalf("%+v", cs)
	}
}

// Spec 006 (T027): Flutter/Dart (pubspec.lock) y proyectos Go fuente (go.mod).
func TestPubAndGoMod(t *testing.T) {
	res, _ := Collect(context.Background(), sysfs.Dir("../../testdata/inventory"), Options{SkipOS: true, AppRoots: []string{"/pub", "/gomod"}})
	got := map[string]Component{}
	for _, c := range res.App {
		got[c.Ecosystem+"|"+c.Name] = c
	}
	want := map[string]string{
		"Pub|http":                     "1.2.0",
		"Pub|collection":               "1.18.0",
		"Go|github.com/gin-gonic/gin":  "1.9.1",
		"Go|golang.org/x/crypto":       "0.17.0",
		"Go|github.com/new/thing":      "1.1.0",
		"Go|github.com/sirupsen/logrus": "1.9.3",
	}
	for k, v := range want {
		c, ok := got[k]
		if !ok || c.Version != v {
			t.Errorf("%s: %+v", k, c)
		}
	}
	if c := got["Pub|http"]; c.PURL != "pkg:pub/http@1.2.0" || len(c.Locations) != 1 || c.Locations[0] != "/pub/app/pubspec.lock" {
		t.Errorf("purl/ubicación Pub: %+v", c)
	}
	if c := got["Go|github.com/gin-gonic/gin"]; c.PURL != "pkg:golang/github.com/gin-gonic/gin@1.9.1" || c.Locations[0] != "/gomod/svc/go.mod" {
		t.Errorf("purl/ubicación Go: %+v", c)
	}
	for _, bad := range []string{"Pub|my_git", "Pub|local_pkg", "Pub|flutter", "Go|github.com/old/thing", "Go|github.com/local/lib", "Go|github.com/excluded/mod"} {
		if _, ok := got[bad]; ok {
			t.Errorf("no debería inventariarse: %s", bad)
		}
	}
}
