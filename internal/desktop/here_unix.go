//go:build !windows

package desktop

import (
	"os"
	"syscall"
)

// execShell reemplaza este proceso por la shell interactiva del usuario, sin argumentos.
func execShell(shell, dir string) error {
	_ = dir
	return syscall.Exec(shell, []string{shell}, os.Environ()) // #nosec G204 -- shell del usuario resuelta por resolveShell, sin argumentos
}
