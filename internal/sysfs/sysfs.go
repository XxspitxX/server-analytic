// Package sysfs ofrece acceso de SOLO LECTURA al sistema de archivos analizado, enraizado
// en un directorio configurable. En producción la raíz es "/" (o la unidad del sistema en
// Windows); en las pruebas apunta a testdata/<fixture>/ para que los detectores se
// prueben con árboles simulados.
package sysfs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// DefaultMaxRead es el tamaño máximo por defecto de ReadFile (64 MB).
const DefaultMaxRead = 64 << 20

// ErrTooLarge indica que el archivo supera el máximo de lectura.
var ErrTooLarge = errors.New("archivo demasiado grande")

// FS es un sistema de archivos de solo lectura con raíz.
type FS struct {
	root    string
	maxRead int64
}

// Host devuelve el FS real del equipo.
func Host() *FS {
	root := "/"
	if runtime.GOOS == "windows" {
		root = os.Getenv("SystemDrive") + `\`
		if root == `\` {
			root = `C:\`
		}
	}
	return &FS{root: root, maxRead: DefaultMaxRead}
}

// Dir devuelve un FS enraizado en dir (usado en pruebas).
func Dir(dir string) *FS {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}
	return &FS{root: abs, maxRead: DefaultMaxRead}
}

// Root devuelve la raíz real.
func (f *FS) Root() string { return f.root }

// IsHost indica si el FS apunta al sistema real.
func (f *FS) IsHost() bool { return f.root == "/" || (len(f.root) == 3 && f.root[1] == ':') }

// Real traduce una ruta lógica del sistema analizado ("/etc/passwd") a la ruta real.
func (f *FS) Real(p string) string {
	if f.IsHost() {
		if runtime.GOOS == "windows" && strings.HasPrefix(p, "/") {
			return filepath.Join(f.root, filepath.FromSlash(p))
		}
		return p
	}
	if vol := filepath.VolumeName(p); vol != "" {
		p = p[len(vol):]
	}
	return filepath.Join(f.root, filepath.FromSlash(p))
}

// Logical traduce una ruta real a la ruta lógica del sistema analizado.
func (f *FS) Logical(real string) string {
	if f.IsHost() {
		return real
	}
	rel, err := filepath.Rel(f.root, real)
	if err != nil {
		return real
	}
	return "/" + filepath.ToSlash(rel)
}

// ReadFile lee un archivo completo (hasta maxRead bytes).
func (f *FS) ReadFile(p string) ([]byte, error) { return f.ReadFileMax(p, f.maxRead) }

// ReadFileMax lee un archivo completo con un máximo explícito.
func (f *FS) ReadFileMax(p string, max int64) ([]byte, error) {
	fh, err := os.Open(f.Real(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }() // solo lectura
	st, err := fh.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() > max {
		return nil, fmt.Errorf("%w: %s (%d bytes)", ErrTooLarge, p, st.Size())
	}
	return io.ReadAll(io.LimitReader(fh, max+1))
}

// Open abre un archivo para lectura.
func (f *FS) Open(p string) (*os.File, error) { return os.Open(f.Real(p)) }

// ReadDir lista un directorio.
func (f *FS) ReadDir(p string) ([]os.DirEntry, error) { return os.ReadDir(f.Real(p)) }

// Stat sigue symlinks.
func (f *FS) Stat(p string) (os.FileInfo, error) { return os.Stat(f.Real(p)) }

// Lstat no sigue symlinks.
func (f *FS) Lstat(p string) (os.FileInfo, error) { return os.Lstat(f.Real(p)) }

// Readlink lee el destino de un symlink. En FS de prueba devuelve el destino literal.
func (f *FS) Readlink(p string) (string, error) { return os.Readlink(f.Real(p)) }

// Exists indica si la ruta existe.
func (f *FS) Exists(p string) bool {
	_, err := os.Lstat(f.Real(p))
	return err == nil
}

// WalkDir recorre un árbol; fn recibe rutas lógicas.
func (f *FS) WalkDir(p string, fn fs.WalkDirFunc) error {
	return filepath.WalkDir(f.Real(p), func(real string, d fs.DirEntry, err error) error {
		return fn(f.Logical(real), d, err)
	})
}

// Glob devuelve rutas lógicas que coinciden con el patrón.
func (f *FS) Glob(pattern string) []string {
	matches, _ := filepath.Glob(f.Real(pattern))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, f.Logical(m))
	}
	return out
}
