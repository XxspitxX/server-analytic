// Command server-analytic-console es la consola de análisis local (spec 008). Sirve una página
// solo en loopback mientras el operador la tiene abierta. Es el único binario de la
// herramienta con código de red: el análisis (cmd/server-analytic) sigue sin red.
package main

import (
	"os"

	"server-analytic/internal/console"
)

func main() { os.Exit(console.Main(os.Args[1:])) }
