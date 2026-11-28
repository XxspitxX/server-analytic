package apply

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"server-analytic/internal/inventory"
)

// rePkg es la lista estricta de caracteres de un nombre de paquete (salvaguarda 5). No admite
// espacios, separadores de shell ni un guion inicial (que el gestor tomaría como opción).
var rePkg = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_:@~-]{0,127}$`)

// ValidatePackage acepta el nombre solo si cumple la lista de caracteres Y existe en el
// inventario del análisis.
func ValidatePackage(name string, inv *inventory.Result) error {
	if !rePkg.MatchString(name) {
		return fmt.Errorf("invalid package name %q", name)
	}
	if inv == nil {
		return errors.New("no inventory to validate the package against")
	}
	for _, c := range inv.OS {
		if c.Name == name {
			return nil
		}
	}
	return fmt.Errorf("package %q is not installed on this machine", name)
}

// ValidateQuarantinePath acepta solo rutas absolutas y limpias, sin caracteres de control, de
// un archivo regular (no symlink) que existe y no está dentro de los directorios de la
// herramienta.
func ValidateQuarantinePath(p string, toolDirs []string) error {
	if p == "" || strings.ContainsAny(p, "\x00\n\r") {
		return fmt.Errorf("invalid path %q", p)
	}
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return fmt.Errorf("path must be absolute and clean: %q", p)
	}
	st, err := os.Lstat(p)
	if err != nil {
		return fmt.Errorf("cannot access %s: %w", p, err)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", p)
	}
	for _, d := range toolDirs {
		if d == "" {
			continue
		}
		if rel, err := filepath.Rel(d, p); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%s is inside the tool directories", p)
		}
	}
	return nil
}

// resolveBinary devuelve la ruta absoluta del primer binario disponible.
func resolveBinary(look func(string) (string, error), names ...string) (string, error) {
	for _, n := range names {
		p, err := look(n)
		if err != nil {
			continue
		}
		if !filepath.IsAbs(p) {
			return "", fmt.Errorf("%s resolved to a relative path", n)
		}
		return p, nil
	}
	return "", fmt.Errorf("none of %v is installed", names)
}
