// Command outfscheck ejecuta el analizador outfscheck sobre paquetes Go.
package main

import (
	"golang.org/x/tools/go/analysis/singlechecker"

	"server-analytic/internal/tools/outfscheck"
)

func main() { singlechecker.Main(outfscheck.Analyzer) }
