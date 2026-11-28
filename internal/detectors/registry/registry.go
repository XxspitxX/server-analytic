// Package registry registra los detectores en el orden de ejecución: primero los rápidos y
// críticos, para que aparezcan antes en la salida en vivo.
package registry

import (
	"server-analytic/internal/detectors"
	"server-analytic/internal/detectors/accounts"
	"server-analytic/internal/detectors/appdeps"
	"server-analytic/internal/detectors/filesystem"
	"server-analytic/internal/detectors/hardening"
	"server-analytic/internal/detectors/malware"
	"server-analytic/internal/detectors/ospackages"
	"server-analytic/internal/detectors/patchlevel"
	"server-analytic/internal/detectors/persistence"
	"server-analytic/internal/detectors/ports"
	"server-analytic/internal/detectors/processes"
)

// All devuelve los 10 detectores en orden de ejecución.
func All() []detectors.Detector {
	return []detectors.Detector{
		patchlevel.Detector{},
		accounts.Detector{},
		ports.Detector{},
		processes.Detector{},
		persistence.Detector{},
		ospackages.Detector{},
		appdeps.Detector{},
		hardening.Detector{},
		filesystem.Detector{},
		malware.Detector{},
	}
}
