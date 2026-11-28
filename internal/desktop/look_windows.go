//go:build windows

package desktop

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// lookSystem busca binarios solo en las carpetas de Windows (System32 y Windows).
func lookSystem(name string) (string, error) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	la := os.Getenv("LOCALAPPDATA")
	for _, d := range []string{filepath.Join(root, "System32"), root, filepath.Join(la, "Microsoft", "WindowsApps")} {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", os.ErrNotExist
}

// detach crea el proceso en su propio grupo, sin heredar la consola.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000200 | 0x00000008} // CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS
}
