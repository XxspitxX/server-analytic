//go:build linux

package desktop

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
)

// ErrAlreadyOpen indica que la misma solución ya está abierta en otra ventana.
var ErrAlreadyOpen = errors.New("this fix is already open in another window")

// Lock toma un candado por solución (O_EXCL) en $XDG_RUNTIME_DIR o el directorio temporal,
// para que un doble clic no abra dos aplicaciones de la misma solución. Devuelve la función
// que lo libera.
func Lock(fixID string) (func(), error) {
	if !reFixID.MatchString(fixID) {
		return nil, ErrInvalidLink
	}
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" || !filepath.IsAbs(dir) {
		dir = os.TempDir()
	}
	p := filepath.Join(dir, "server-analytic-fix-"+fixID+".lock")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 G703 -- nombre fijo con ID validado, en el runtime dir del propio usuario
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, ErrAlreadyOpen
		}
		return nil, err
	}
	_ = f.Close()
	return func() { _ = os.Remove(p) }, nil // #nosec G703 -- el candado propio recién creado
}

// RunFix ejecuta `fix <ID> --wait` en la misma terminal, con sudo si no se es root (sudo pide
// la contraseña aquí, con el operador presente). Hereda stdin/stdout/stderr.
func RunFix(exe, fixID, outDir, dataDir string) (int, error) {
	if !reFixID.MatchString(fixID) || !filepath.IsAbs(exe) {
		return 10, ErrInvalidLink
	}
	argv := []string{exe, "fix", fixID, "--output-dir", outDir, "--data-dir", dataDir, "--wait"}
	if os.Geteuid() != 0 {
		sudo, err := systemLook("sudo")
		if err != nil {
			return 10, errors.New("sudo is not installed: run the fix as root")
		}
		argv = append([]string{sudo}, argv...)
	}
	cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- binario propio y sudo con rutas absolutas; ID validado
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return 11, err
	}
	return 0, nil
}
