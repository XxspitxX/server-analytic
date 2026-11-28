//go:build darwin || windows

package desktop

import (
	"path/filepath"
	"runtime"
)

// OpenTerminal abre una terminal con la sesión paso a paso de la solución (macOS y Windows).
// La consola ya comprobó que el reporte es de este equipo; la sesión exige sus salvaguardas.
func OpenTerminal(exe, fixID, hostID, outDir, dataDir string) error {
	if !ValidIDs(fixID, hostID) || !filepath.IsAbs(exe) {
		return ErrInvalidLink
	}
	args, err := StepsArgs(runtime.GOOS, exe, fixID, outDir, dataDir, lookSystem)
	if err != nil {
		return err
	}
	argv, err := terminalArgvFor(runtime.GOOS, args, lookSystem, nil)
	if err != nil {
		return err
	}
	return start(argv)
}
