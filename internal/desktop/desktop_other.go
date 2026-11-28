//go:build !linux

package desktop

import "errors"

// RegisterOptions configura el registro del enlace.
type RegisterOptions struct {
	Exe, OutputDir, DataDir string
	User                    string
	Getenv                  func(string) string
}

// Result lista los archivos tocados.
type Result struct{ Created, Updated, Removed []string }

// LinkStatus informa si el enlace "Resolver" está registrado (solo Linux).
type LinkStatus struct {
	Registered    bool
	DesktopPath   string
	DesktopExists bool
	MimeappsPath  string
	MimeHandler   bool
}

// Register no está soportado fuera de Linux.
func Register(RegisterOptions) (Result, error) { return Result{}, ErrUnsupported }

// Status no está soportado fuera de Linux.
func Status(RegisterOptions) (LinkStatus, error) { return LinkStatus{}, ErrUnsupported }

// Unregister no está soportado fuera de Linux.
func Unregister(RegisterOptions) (Result, error) { return Result{}, ErrUnsupported }

// LogRejected no hace nada fuera de Linux.
func LogRejected(string) {}

// ErrAlreadyOpen indica que la misma solución ya está abierta en otra ventana.
var ErrAlreadyOpen = errors.New("this fix is already open in another window")

// Lock no está soportado fuera de Linux.
func Lock(string) (func(), error) { return nil, ErrUnsupported }

// RunFix no está soportado fuera de Linux.
func RunFix(exe, fixID, outDir, dataDir string) (int, error) { return 10, ErrUnsupported }
