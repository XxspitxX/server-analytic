package i18n

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestBasic(t *testing.T) {
	if SeverityLabel("high") != "ALTA" || DomainLabel("network_ports") != "puertos" {
		t.Fatal("etiquetas incorrectas")
	}
	if T("live.progress", 40, 1, 10, 3, "00:00:05") != "progreso: 40% · 1/10 áreas · 3 hallazgos · 00:00:05" {
		t.Fatal(T("live.progress", 40, 1, 10, 3, "00:00:05"))
	}
	if T("no.existe") != "!no.existe!" {
		t.Fatal("clave inexistente")
	}
}

// TestAllKeysUsedExist busca llamadas a i18n.T en el código y exige que la clave exista.
func TestAllKeysUsedExist(t *testing.T) {
	re := regexp.MustCompile(`i18n\.T\("([a-z0-9_.]+)"`)
	root := "../.."
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && (d.Name() == "testdata" || d.Name() == ".git" || d.Name() == "specs" || d.Name() == "legacy") {
			return filepath.SkipDir
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		b, _ := os.ReadFile(p)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			if !strings.HasSuffix(m[1], ".") && !Has(m[1]) {
				t.Errorf("%s: clave i18n inexistente %q", p, m[1])
			}
		}
		return nil
	})
}
