// Package data embebe los datos curados que usa el constructor de la base (spec 006):
// el catálogo de familias de malware y las listas de nombres de paquetes populares.
// Solo lo usa server-analytic-db, nunca el escáner.
package data

import (
	"bufio"
	"bytes"
	"embed"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"

	"server-analytic/internal/vulndb"
)

//go:embed malware-families.yaml
var familiesYAML []byte

//go:embed popular-packages/*.txt
var popularFS embed.FS

// popularFile mapea el ecosistema OSV al archivo de nombres populares.
var popularFile = map[string]string{
	"PyPI": "pypi", "npm": "npm", "Go": "go", "Pub": "pub", "RubyGems": "rubygems", "Maven": "maven",
	"NuGet": "nuget", "crates.io": "crates.io", "Packagist": "packagist",
}

// Popular devuelve los nombres de paquetes populares de un ecosistema (nil si no hay lista).
func Popular(eco string) []string {
	f, ok := popularFile[eco]
	if !ok {
		return nil
	}
	b, err := popularFS.ReadFile("popular-packages/" + f + ".txt")
	if err != nil {
		return nil
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// Catalog devuelve las familias curadas, validadas (data-model §1), con Curated=true.
func Catalog() ([]vulndb.Family, error) {
	var list []vulndb.Family
	if err := yaml.Unmarshal(familiesYAML, &list); err != nil {
		return nil, fmt.Errorf("malware-families.yaml: %w", err)
	}
	seen := map[string]bool{}
	for i := range list {
		f := &list[i]
		f.Curated = true
		if !f.Validate() {
			return nil, fmt.Errorf("malware-families.yaml: familia inválida %q", f.ID)
		}
		if seen[f.ID] {
			return nil, fmt.Errorf("malware-families.yaml: id duplicado %q", f.ID)
		}
		seen[f.ID] = true
		if f.Guide != "" && !strings.HasPrefix(f.Guide, "family/") {
			return nil, fmt.Errorf("malware-families.yaml: %s: guide debe ser family/<id>", f.ID)
		}
		for _, r := range f.Refs {
			if !strings.HasPrefix(r, "https://") {
				return nil, fmt.Errorf("malware-families.yaml: %s: refs solo admite URL https", f.ID)
			}
		}
	}
	return list, nil
}
