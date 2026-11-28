package accounts

import (
	_ "embed"
	"strings"
)

// Lista embebida de hashes de credenciales por defecto conocidos (spec 011, US2, FR-004).
// La detección es por COMPARACIÓN EXACTA, nunca por cracking (research R2).
//
//go:embed default_hashes.txt
var defaultHashesRaw string

// defaultHashes es el conjunto de hashes de default conocidos, cargado una vez.
var defaultHashes = parseDefaultHashes(defaultHashesRaw)

func parseDefaultHashes(raw string) map[string]bool {
	set := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// El hash es el primer campo; lo que sigue (espacios o '#') es descripción.
		hash := line
		if i := strings.IndexAny(line, " \t#"); i >= 0 {
			hash = strings.TrimSpace(line[:i])
		}
		if hash != "" {
			set[hash] = true
		}
	}
	return set
}

// isDefaultHash indica si el campo de hash de /etc/shadow coincide EXACTAMENTE con un hash de
// credencial por defecto conocido. No intenta adivinar ni crackear (FR-005).
func isDefaultHash(shadowHashField string) bool {
	h := strings.TrimSpace(shadowHashField)
	if h == "" || h == "*" || h == "!" || strings.HasPrefix(h, "!") || h == "x" {
		return false // cuenta bloqueada/sin hash: no es "default"
	}
	return defaultHashes[h]
}
