package desktop

import "os"

// El registro del enlace escribe en la configuración del usuario (III, Integraciones).
func f() { _ = os.WriteFile("x.desktop", nil, 0o600) }
