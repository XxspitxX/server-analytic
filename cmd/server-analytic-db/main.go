// Command server-analytic-db construye y firma la base de vulnerabilidades offline (.sadb)
// en una estación con internet. NUNCA se despliega en los servidores analizados.
package main

import (
	"os"

	"server-analytic/dbbuilder"
)

func main() { os.Exit(dbbuilder.Execute()) }
