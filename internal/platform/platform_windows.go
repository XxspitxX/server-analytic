//go:build windows

package platform

import (
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"server-analytic/internal/sysfs"
	rs "server-analytic/pkg/reportschema"
)

func detectOS(_ *sysfs.FS, h *Host) {
	h.OSName = "Windows"
	v := windows.RtlGetVersion()
	h.WinBuild = int(v.BuildNumber)
	h.Kernel = fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
	h.WinServer = v.ProductType != 1 // VER_NT_WORKSTATION = 1
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		defer k.Close()
		if s, _, err := k.GetStringValue("ProductName"); err == nil {
			h.WinProductName = s
			h.OSName = s
		}
		if s, _, err := k.GetStringValue("DisplayVersion"); err == nil {
			h.WinDisplay = s
		}
		if u, _, err := k.GetIntegerValue("UBR"); err == nil {
			h.WinUBR = int(u)
		}
		if s, _, err := k.GetStringValue("CurrentBuild"); err == nil {
			if b, err := strconv.Atoi(s); err == nil {
				h.WinBuild = b
			}
		}
	}
	// Windows 11 sigue reportando "Windows 10" en ProductName.
	if !h.WinServer && h.WinBuild >= 22000 {
		h.OSName = strings.Replace(h.OSName, "Windows 10", "Windows 11", 1)
	}
	h.OSVersion = fmt.Sprintf("%s (%d.%d)", h.WinDisplay, h.WinBuild, h.WinUBR)
	h.OSVersion = strings.TrimSpace(h.OSVersion)
	h.Environment = windowsEnvironment()
	h.Privilege = rs.PrivilegeLimited
	if windows.GetCurrentProcessToken().IsElevated() {
		h.Privilege = rs.PrivilegeAdmin
	}
}

func windowsEnvironment() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, registry.QUERY_VALUE)
	if err != nil {
		return "unknown"
	}
	defer k.Close()
	s := ""
	for _, n := range []string{"SystemManufacturer", "SystemProductName"} {
		if v, _, err := k.GetStringValue(n); err == nil {
			s += strings.ToLower(v) + " "
		}
	}
	for _, m := range []string{"vmware", "virtualbox", "kvm", "qemu", "xen", "virtual machine", "amazon ec2", "google"} {
		if strings.Contains(s, m) {
			return "vm"
		}
	}
	return "physical"
}

func machineID(_ *sysfs.FS) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	s, _, _ := k.GetStringValue("MachineGuid")
	return s
}

// LowerPriority activa el modo background (CPU e IO de baja prioridad).
func LowerPriority() error {
	const processModeBackgroundBegin = 0x00100000
	return windows.SetPriorityClass(windows.CurrentProcess(), processModeBackgroundBegin)
}
