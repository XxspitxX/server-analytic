package desktop

import (
	"errors"
	"regexp"
)

// reLink es la forma exacta del enlace (constitución I, 2.1.1). Se tolera una barra antes de
// "?" que agregan algunos navegadores. No se decodifica "%" ni se normalizan mayúsculas.
var reLink = regexp.MustCompile(`^server-analytic://fix/(FIX-[0-9A-F]{6})/?\?host=([0-9a-f]{64})$`)

var reFixID = regexp.MustCompile(`^FIX-[0-9A-F]{6}$`)
var reHost = regexp.MustCompile(`^[0-9a-f]{64}$`)

type unsupported struct{}

func (unsupported) Error() string { return "Resolve links are only available on Linux for now." }

// ErrUnsupported: en esta versión el enlace "Resolver" solo existe en Linux (FR-008).
var ErrUnsupported error = unsupported{}

// ErrInvalidLink indica un enlace con otra forma.
var ErrInvalidLink = errors.New("invalid server-analytic link")

// ParseLink valida el enlace y devuelve el ID de la solución y el host del reporte.
func ParseLink(raw string) (fixID, hostID string, err error) {
	if len(raw) > 200 {
		return "", "", ErrInvalidLink
	}
	m := reLink.FindStringSubmatch(raw)
	if m == nil {
		return "", "", ErrInvalidLink
	}
	return m[1], m[2], nil
}

// ValidIDs revalida un ID de solución y un host (los recibe --link-session como argumentos).
func ValidIDs(fixID, hostID string) bool {
	return reFixID.MatchString(fixID) && reHost.MatchString(hostID)
}

// Link arma el enlace de una solución (lo usa el reporte HTML).
func Link(fixID, hostID string) string {
	if !ValidIDs(fixID, hostID) {
		return ""
	}
	return "server-analytic://fix/" + fixID + "?host=" + hostID
}
