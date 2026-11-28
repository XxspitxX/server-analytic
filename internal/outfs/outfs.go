// Package outfs es el ÚNICO punto del escáner autorizado a escribir en disco
// (constitución, Principio III). Solo acepta rutas dentro de las raíces configuradas
// (output-dir y data-dir); los archivos se crean con modo 0600 y los directorios 0700
// (en Windows se aplica una ACL equivalente).
package outfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrOutsideRoot indica un intento de escritura fuera de las raíces permitidas.
var ErrOutsideRoot = errors.New("escritura fuera del directorio permitido")

const (
	fileMode = 0o600
	dirMode  = 0o700
)

// Writer escribe solo dentro de sus raíces.
type Writer struct {
	roots []string
}

// New crea un Writer con las raíces permitidas (se crean si no existen).
func New(roots ...string) (*Writer, error) {
	w := &Writer{}
	for _, r := range roots {
		abs, err := filepath.Abs(r)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(abs, dirMode); err != nil {
			return nil, fmt.Errorf("no se puede crear %s: %w", abs, err)
		}
		real, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, err
		}
		_ = applyACL(real, true)
		w.roots = append(w.roots, real)
	}
	return w, nil
}

// Roots devuelve las raíces resueltas.
func (w *Writer) Roots() []string { return append([]string{}, w.roots...) }

// check valida que path quede dentro de alguna raíz, resolviendo symlinks del
// ancestro existente más cercano.
func (w *Writer) check(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	// Resolver el ancestro existente más profundo.
	existing := abs
	var rest []string
	for {
		if _, err := os.Lstat(existing); err == nil {
			break
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			break
		}
		rest = append([]string{filepath.Base(existing)}, rest...)
		existing = parent
	}
	real, err := filepath.EvalSymlinks(existing)
	if err != nil {
		return "", err
	}
	full := filepath.Join(append([]string{real}, rest...)...)
	for _, r := range w.roots {
		if full == r || strings.HasPrefix(full, r+string(filepath.Separator)) {
			return full, nil
		}
	}
	return "", fmt.Errorf("%w: %s", ErrOutsideRoot, path)
}

// MkdirAll crea un directorio (0700) dentro de las raíces.
func (w *Writer) MkdirAll(path string) error {
	p, err := w.check(path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(p, dirMode); err != nil {
		return err
	}
	return applyACL(p, true)
}

// WriteFileAtomic escribe un archivo completo (tmp + rename) con modo 0600.
func (w *Writer) WriteFileAtomic(path string, data []byte) error {
	p, err := w.check(path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), dirMode); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(fileMode); err != nil && !isWindows() {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, p); err != nil {
		return err
	}
	return applyACL(p, false)
}

// Append abre (o crea) un archivo en modo append con permisos 0600.
func (w *Writer) Append(path string) (*os.File, error) {
	p, err := w.check(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(p), dirMode); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, fileMode)
	if err != nil {
		return nil, err
	}
	_ = applyACL(p, false)
	return f, nil
}

// Rename renombra dentro de las raíces.
func (w *Writer) Rename(from, to string) error {
	a, err := w.check(from)
	if err != nil {
		return err
	}
	b, err := w.check(to)
	if err != nil {
		return err
	}
	return os.Rename(a, b)
}

// RemoveAll borra un árbol dentro de las raíces (nunca una raíz completa).
func (w *Writer) RemoveAll(path string) error {
	p, err := w.check(path)
	if err != nil {
		return err
	}
	for _, r := range w.roots {
		if p == r {
			return fmt.Errorf("%w: no se puede borrar la raíz %s", ErrOutsideRoot, r)
		}
	}
	return os.RemoveAll(p)
}

// Remove borra un archivo dentro de las raíces.
func (w *Writer) Remove(path string) error {
	p, err := w.check(path)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

func isWindows() bool { return filepath.Separator == '\\' }
