// Command server-analytic es el analizador local de seguridad para servidores.
// Se ejecuta en local, en solo lectura y sin ninguna conexión de red.
package main

import (
	"os"

	"server-analytic/internal/cli"
)

func main() { os.Exit(cli.Execute()) }
