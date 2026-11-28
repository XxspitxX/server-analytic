//go:build linux

package platform

import (
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"server-analytic/internal/sysfs"
	rs "server-analytic/pkg/reportschema"
)

func detectOS(fs *sysfs.FS, h *Host) {
	h.Distro = ParseOSRelease(fs)
	h.OSName = h.Distro.Name
	h.OSVersion = h.Distro.VersionID
	if b, err := fs.ReadFileMax("/proc/sys/kernel/osrelease", 256); err == nil {
		h.Kernel = strings.TrimSpace(string(b))
	}
	h.Environment = linuxEnvironment(fs, h.Kernel)
	h.Privilege = rs.PrivilegeLimited
	if os.Geteuid() == 0 {
		h.Privilege = rs.PrivilegeAdmin
	}
}

func linuxEnvironment(fs *sysfs.FS, kernel string) string {
	if fs.Exists("/dev/.cros_milestone") || fs.Exists("/opt/google/cros-containers") {
		return "crostini"
	}
	k := strings.ToLower(kernel)
	if strings.Contains(k, "microsoft") || strings.Contains(k, "wsl") {
		return "wsl"
	}
	if fs.Exists("/.dockerenv") || fs.Exists("/run/.containerenv") {
		return "container"
	}
	if b, err := fs.ReadFileMax("/proc/1/cgroup", 1<<16); err == nil {
		s := string(b)
		for _, m := range []string{"docker", "kubepods", "containerd", "lxc", "libpod"} {
			if strings.Contains(s, m) {
				return "container"
			}
		}
	}
	if b, err := fs.ReadFileMax("/proc/1/environ", 1<<16); err == nil && strings.Contains(string(b), "container=") {
		return "container"
	}
	vendor := ""
	for _, p := range []string{"/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/product_name"} {
		if b, err := fs.ReadFileMax(p, 512); err == nil {
			vendor += strings.ToLower(string(b)) + " "
		}
	}
	for _, m := range []string{"vmware", "virtualbox", "kvm", "qemu", "xen", "microsoft corporation", "amazon ec2", "google", "openstack", "hvm domu", "parallels", "bochs"} {
		if strings.Contains(vendor, m) {
			return "vm"
		}
	}
	if b, err := fs.ReadFileMax("/proc/cpuinfo", 1<<20); err == nil && strings.Contains(string(b), "hypervisor") {
		return "vm"
	}
	if vendor != "" {
		return "physical"
	}
	return "unknown"
}

func machineID(fs *sysfs.FS) string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := fs.ReadFileMax(p, 256); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	return ""
}

// LowerPriority baja la prioridad de CPU (nice 19) y de IO (clase idle).
func LowerPriority() error {
	err := unix.Setpriority(unix.PRIO_PROCESS, 0, 19)
	const ioprioClassIdle = 3
	const ioprioWhoProcess = 1
	_, _, e := unix.Syscall(unix.SYS_IOPRIO_SET, ioprioWhoProcess, 0, uintptr(ioprioClassIdle<<13))
	if err == nil && e != 0 {
		err = e
	}
	return err
}
