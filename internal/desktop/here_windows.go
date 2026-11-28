//go:build windows

package desktop

import (
	"os"
	"os/exec"
)

// execShell abre la shell del usuario (cmd.exe o %COMSPEC%) en dir, sin argumentos, y espera.
func execShell(shell, dir string) error {
	cmd := exec.Command(shell) // #nosec G204 -- %COMSPEC% del usuario, sin argumentos
	cmd.Dir = dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
