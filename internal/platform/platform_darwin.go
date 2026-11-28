//go:build darwin

package platform

import (
	"context"
	"os"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"
	"howett.net/plist"

	"server-analytic/internal/sysexec"
	"server-analytic/internal/sysfs"
	rs "server-analytic/pkg/reportschema"
)

func detectOS(fs *sysfs.FS, h *Host) {
	h.OSName = "macOS"
	if b, err := fs.ReadFileMax("/System/Library/CoreServices/SystemVersion.plist", 1<<16); err == nil {
		var v struct {
			ProductName    string `plist:"ProductName"`
			ProductVersion string `plist:"ProductVersion"`
		}
		if _, err := plist.Unmarshal(b, &v); err == nil {
			if v.ProductName != "" {
				h.OSName = v.ProductName
			}
			h.OSVersion = v.ProductVersion
		}
	}
	if k, err := unix.Sysctl("kern.osrelease"); err == nil {
		h.Kernel = k
	}
	h.Environment = "physical"
	if hv, err := unix.SysctlUint32("kern.hv_vmm_present"); err == nil && hv == 1 {
		h.Environment = "vm"
	}
	h.Privilege = rs.PrivilegeLimited
	if os.Geteuid() == 0 {
		h.Privilege = rs.PrivilegeAdmin
	}
}

var reUUID = regexp.MustCompile(`"IOPlatformUUID" = "([0-9A-Fa-f-]+)"`)

func machineID(_ *sysfs.FS) string {
	out, err := sysexec.New().Run(context.Background(), "ioreg-uuid", "-rd1", "-c", "IOPlatformExpertDevice")
	if err != nil {
		return ""
	}
	if m := reUUID.FindStringSubmatch(string(out)); m != nil {
		return strings.ToLower(m[1])
	}
	return ""
}

// LowerPriority baja la prioridad de CPU (nice 19) y, si es posible, la de IO.
func LowerPriority() error {
	err := unix.Setpriority(unix.PRIO_PROCESS, 0, 19)
	// setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_PROCESS, IOPOL_THROTTLE) no está expuesto
	// en x/sys sin cgo; se acepta solo nice.
	return err
}
