//go:build !linux && !darwin && !windows

package desktop

// OpenTerminal no está soportado en este sistema.
func OpenTerminal(exe, fixID, hostID, outDir, dataDir string) error { return ErrUnsupported }
