package apply

import (
	"os"
	"os/exec"
)

// El modo Apply puede ejecutar comandos y mover archivos (Principio III v2.0.0).
func f() {
	_ = exec.Command("/usr/bin/apt-get", "update")
	_ = os.Rename("a", "b")
}
