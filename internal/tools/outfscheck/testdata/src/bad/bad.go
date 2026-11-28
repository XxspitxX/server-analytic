package bad

import (
	"os"
	"os/exec"
)

func f() {
	_ = os.WriteFile("x", nil, 0o600)                       // want `os.WriteFile fuera de internal/outfs`
	_, _ = os.OpenFile("x", os.O_CREATE|os.O_WRONLY, 0o600) // want `os.OpenFile con flags de escritura`
	_, _ = os.OpenFile("x", os.O_RDONLY, 0)
	_, _ = os.ReadFile("x")
	_ = exec.Command("ls") // want `os/exec.Command fuera de`
}
