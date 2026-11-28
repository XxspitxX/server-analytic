package applyx

import "os/exec"

// Un paquete con un nombre parecido NO hereda la excepción.
func f() {
	_ = exec.Command("ls") // want `os/exec.Command fuera de`
}
