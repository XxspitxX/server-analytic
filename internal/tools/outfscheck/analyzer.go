// Package outfscheck es un analizador estático que hace cumplir el Principio III:
// prohíbe escrituras a disco y ejecución de procesos fuera de internal/outfs e
// internal/sysexec.
package outfscheck

import (
	"go/ast"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
)

// Analyzer es el analizador outfscheck.
var Analyzer = &analysis.Analyzer{
	Name: "outfscheck",
	Doc:  "prohíbe escrituras a disco y exec fuera de internal/outfs e internal/sysexec",
	Run:  run,
}

// Paquetes autorizados (sufijo del import path).
var allowed = []string{"internal/outfs", "internal/sysexec", "internal/tools/outfscheck",
	// Principio III v2.0.0: único paquete autorizado a modificar el sistema (modo Apply, una
	// solución a la vez, con confirmación). El análisis no lo importa (tests/nonet).
	"internal/apply",
	// Constitución III (v2.1): integraciones de escritorio explícitas y reversibles (enlace
	// "Resolver"). Solo lo importa internal/cli/fix_link.go (tests/nonet).
	"internal/desktop"}

// Paquetes fuera del escáner que no se revisan (builder de la base usa red/escritura).
var exempt = []string{"/dbbuilder", "cmd/server-analytic-db", "internal/vulndb/vulndbtest", "/tests/"}

var forbidden = map[string]map[string]bool{
	"os": {"Create": true, "WriteFile": true, "Remove": true, "RemoveAll": true, "Rename": true,
		"Mkdir": true, "MkdirAll": true, "MkdirTemp": true, "CreateTemp": true, "Chmod": true,
		"Chown": true, "Truncate": true, "Symlink": true, "Link": true, "Lchown": true, "Chtimes": true},
	"os/exec":   {"Command": true, "CommandContext": true},
	"io/ioutil": {"WriteFile": true, "TempFile": true, "TempDir": true},
	"syscall":   {"Exec": true, "ForkExec": true, "StartProcess": true},
}

const writeFlags = "O_WRONLY|O_RDWR|O_CREATE|O_APPEND|O_TRUNC"

func isAllowed(path string) bool {
	for _, a := range allowed {
		if strings.HasSuffix(path, a) || strings.Contains(path, a+"/") {
			return true
		}
	}
	for _, e := range exempt {
		if strings.Contains(path, e) || strings.HasSuffix(path, strings.TrimSuffix(e, "/")) {
			return true
		}
	}
	return false
}

func run(pass *analysis.Pass) (any, error) {
	if isAllowed(pass.Pkg.Path()) {
		return nil, nil
	}
	for _, file := range pass.Files {
		fname := pass.Fset.Position(file.Pos()).Filename
		if strings.HasSuffix(fname, "_test.go") {
			continue
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			obj, ok := pass.TypesInfo.Uses[sel.Sel].(*types.Func)
			if !ok || obj.Pkg() == nil {
				return true
			}
			pkg, name := obj.Pkg().Path(), obj.Name()
			if forbidden[pkg][name] {
				pass.Reportf(call.Pos(), "%s.%s fuera de internal/outfs o internal/sysexec (Principio III)", pkg, name)
				return true
			}
			if pkg == "os" && name == "OpenFile" && len(call.Args) >= 2 && usesWriteFlag(call.Args[1]) {
				pass.Reportf(call.Pos(), "os.OpenFile con flags de escritura fuera de internal/outfs (Principio III)")
			}
			return true
		})
	}
	return nil, nil
}

func usesWriteFlag(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && strings.Contains(writeFlags, id.Name) && strings.HasPrefix(id.Name, "O_") && id.Name != "O_RDONLY" {
			found = true
		}
		return true
	})
	return found
}
