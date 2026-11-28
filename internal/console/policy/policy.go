// Package policy decide si la consola de análisis (y su IA) está deshabilitada por política del
// servidor o del paquete (constitución I, "Consola de análisis local", salvaguarda 5). No tiene
// red: lo importan el comando `console` del binario del análisis y la propia consola.
package policy

import (
	"os"
	"path/filepath"
	"runtime"
)

// Nombres de los archivos de política.
const (
	NoConsole   = "no-console"
	NoConsoleAI = "no-console-ai"
)

// dirs devuelve dónde se buscan las políticas: la carpeta del sistema, la del ejecutable y la
// del paquete (la carpeta padre de bin/).
func dirs(goos, exeDir string, getenv func(string) string, sysRoot string) []string {
	var out []string
	switch goos {
	case "windows":
		pd := getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		out = append(out, filepath.Join(pd, "server-analytic"))
	default:
		out = append(out, filepath.Join(sysRoot, "etc", "server-analytic"))
	}
	if exeDir != "" {
		out = append(out, exeDir)
		if filepath.Base(exeDir) == "bin" {
			out = append(out, filepath.Dir(exeDir))
		}
	}
	return out
}

// Checker busca archivos de política. SysRoot permite pruebas con una raíz falsa ("/" en uso
// normal).
type Checker struct {
	GOOS    string
	ExeDir  string
	Getenv  func(string) string
	SysRoot string
}

// Default devuelve el Checker del equipo para el ejecutable exe.
func Default(exe string) Checker {
	d := ""
	if exe != "" {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		d = filepath.Dir(exe)
	}
	return Checker{GOOS: runtime.GOOS, ExeDir: d, Getenv: os.Getenv, SysRoot: "/"}
}

func (c Checker) find(name string) (string, bool) {
	getenv := c.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	root := c.SysRoot
	if root == "" {
		root = "/"
	}
	for _, d := range dirs(c.GOOS, c.ExeDir, getenv, root) {
		p := filepath.Join(d, name)
		if _, err := os.Stat(p); err == nil {
			return p, true
		}
	}
	return "", false
}

// Blocked indica si la consola está deshabilitada y por qué archivo.
func (c Checker) Blocked() (string, bool) { return c.find(NoConsole) }

// AIBlocked indica si la IA de la consola está deshabilitada y por qué archivo.
func (c Checker) AIBlocked() (string, bool) { return c.find(NoConsoleAI) }
