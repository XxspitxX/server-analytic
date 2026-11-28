package cli

import (
	"os"
	"path/filepath"
)

// selfDirs devuelve las rutas de la propia herramienta que no deben analizarse: la carpeta
// del ejecutable (y la del paquete si el binario está en bin/), los reportes y la base.
func selfDirs(outDir, dataDir string) []string {
	dirs := []string{outDir, dataDir}
	if exe, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		d := filepath.Dir(exe)
		dirs = append(dirs, filepath.ToSlash(d))
		parent := filepath.Dir(d)
		if _, err := os.Stat(filepath.Join(parent, "base")); err == nil {
			dirs = append(dirs, filepath.ToSlash(parent)) // estructura del zip: <paquete>/bin y <paquete>/base
		}
	}
	return dirs
}
