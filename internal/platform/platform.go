// Package platform detecta el sistema operativo, la distribución, el entorno, los
// privilegios y el identificador estable del host; también baja la prioridad del proceso.
package platform

import (
	"os"
	"runtime"
	"strings"

	"server-analytic/internal/sysfs"
	rs "server-analytic/pkg/reportschema"
)

// Host es la información de plataforma del equipo analizado.
type Host struct {
	HostID      string
	Hostname    string
	OSFamily    string // linux | windows | darwin
	OSName      string
	OSVersion   string
	Kernel      string
	Arch        string
	Environment string
	Privilege   string
	Distro      Distro // solo Linux

	// Windows
	WinProductName string
	WinBuild       int
	WinUBR         int
	WinDisplay     string
	WinServer      bool
}

// IsLinux, IsWindows, IsDarwin son atajos.
func (h Host) IsLinux() bool   { return h.OSFamily == "linux" }
func (h Host) IsWindows() bool { return h.OSFamily == "windows" }
func (h Host) IsDarwin() bool  { return h.OSFamily == "darwin" }

// Family devuelve la familia de remediación: distro_family en Linux, o windows/darwin.
func (h Host) Family() string {
	if h.IsLinux() {
		return h.Distro.Family
	}
	return h.OSFamily
}

// Report convierte a reportschema.Host.
func (h Host) Report() rs.Host {
	out := rs.Host{
		HostID: h.HostID, Hostname: h.Hostname, OSFamily: h.OSFamily, OSName: h.OSName,
		OSVersion: h.OSVersion, KernelVersion: h.Kernel, Arch: h.Arch, Environment: h.Environment,
	}
	if h.IsLinux() {
		fam, id := h.Distro.Family, h.Distro.ID
		out.DistroFamily = &fam
		if id != "" {
			out.DistroID = &id
		}
	}
	return out
}

// Detect detecta la plataforma. fs es la raíz del sistema analizado.
func Detect(fs *sysfs.FS) Host {
	h := Host{OSFamily: osFamily(), Arch: archName(runtime.GOARCH, os.Getenv("GOARM")), Environment: "unknown"}
	h.Hostname, _ = os.Hostname()
	detectOS(fs, &h)
	h.HostID = HostID(machineID(fs), h.Hostname)
	return h
}

func osFamily() string {
	switch runtime.GOOS {
	case "windows":
		return "windows"
	case "darwin":
		return "darwin"
	default:
		return "linux"
	}
}

func archName(goarch, _ string) string {
	switch goarch {
	case "amd64", "arm64", "386", "arm":
		return goarch
	}
	if strings.HasPrefix(goarch, "arm") {
		return "arm"
	}
	return goarch
}
