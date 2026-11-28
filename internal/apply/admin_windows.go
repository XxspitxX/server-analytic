//go:build windows

package apply

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// IsAdmin indica si el proceso corre elevado (Administrador).
func IsAdmin() bool { return windows.GetCurrentProcessToken().IsElevated() }

// PolicyFiles son los archivos de política del servidor que deshabilitan Apply (S10).
func PolicyFiles() []string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return []string{filepath.Join(pd, "server-analytic", "no-apply")}
}
