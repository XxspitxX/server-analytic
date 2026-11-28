// Package safeargs valida valores que se interpolan en los comandos de las guías de
// remediación (constitución III, S5). Son funciones puras: no ejecutan nada ni leen el
// disco. Vive fuera de internal/apply porque el análisis no puede importar apply.
package safeargs

import (
	"regexp"
	"strings"
)

var (
	rePID     = regexp.MustCompile(`^[0-9]{1,10}$`)
	reUnit    = regexp.MustCompile(`^[A-Za-z0-9@._:-]{1,128}\.(service|timer)$`)
	rePackage = regexp.MustCompile(`^[A-Za-z0-9@/._+:~-]{1,214}$`)
	reVersion = regexp.MustCompile(`^[A-Za-z0-9.+~_:-]{1,128}$`)
)

// MaxPath es el largo máximo de una ruta aceptada.
const MaxPath = 4096

// PID valida un identificador de proceso.
func PID(s string) bool { return rePID.MatchString(s) }

// Unit valida el nombre de una unidad systemd (.service o .timer).
func Unit(s string) bool { return reUnit.MatchString(s) && !strings.Contains(s, "..") }

// Path valida una ruta absoluta sin caracteres con significado para la shell. Permite espacios
// (rutas válidas los tienen): quien interpola una ruta en un comando DEBE citarla (QuoteSh/QuotePS
// en internal/remediation), nunca insertarla cruda.
func Path(s string) bool {
	if s == "" || len(s) > MaxPath {
		return false
	}
	if !strings.HasPrefix(s, "/") && !isWindowsAbs(s) {
		return false
	}
	return !strings.ContainsAny(s, "\x00\n\r'\"`$;|&<>")
}

func isWindowsAbs(s string) bool {
	return len(s) >= 3 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' && (s[2] == '\\' || s[2] == '/')
}

// Package valida un nombre de paquete o de módulo.
func Package(s string) bool { return rePackage.MatchString(s) && !strings.HasPrefix(s, "-") }

// Version valida una versión.
func Version(s string) bool { return reVersion.MatchString(s) && !strings.HasPrefix(s, "-") }
