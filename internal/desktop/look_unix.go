//go:build !windows

package desktop

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// lookSystem busca binarios solo en rutas del sistema (nunca en el PATH del usuario).
func lookSystem(name string) (string, error) {
	for _, d := range []string{"/usr/bin", "/usr/local/bin", "/bin", "/usr/sbin", "/sbin", "/opt/homebrew/bin"} {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", os.ErrNotExist
}

// detach separa el proceso lanzado de la sesión de la consola: no muere con ella.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
