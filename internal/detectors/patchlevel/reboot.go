package patchlevel

import (
	"context"
	"strings"

	"github.com/google/osv-scalibr/semantic"

	"server-analytic/internal/detectors"
)

// rebootPending detecta si hay un reinicio pendiente para aplicar actualizaciones.
func rebootPending(ctx context.Context, env *detectors.Env) (bool, string) {
	switch env.Host.OSFamily {
	case "windows":
		return windowsRebootPending()
	case "darwin":
		return false, ""
	}
	for _, p := range []string{"/var/run/reboot-required", "/run/reboot-required"} {
		if env.FS.Exists(p) {
			why := "existe " + p
			if b, err := env.FS.ReadFileMax(p+".pkgs", 64<<10); err == nil {
				pk := strings.Fields(string(b))
				if len(pk) > 5 {
					pk = pk[:5]
				}
				if len(pk) > 0 {
					why += " (paquetes: " + strings.Join(pk, ", ") + ")"
				}
			}
			return true, why
		}
	}
	// Familias rpm: kernel en ejecución menor que el kernel instalado más reciente.
	running := env.Host.Kernel
	if running == "" {
		if b, err := env.FS.ReadFileMax("/proc/sys/kernel/osrelease", 256); err == nil {
			running = strings.TrimSpace(string(b))
		}
	}
	inv, err := env.Inventory.Get(ctx)
	if err != nil || inv == nil || running == "" {
		return false, ""
	}
	newest := ""
	for _, c := range inv.OS {
		if c.Name != "kernel" && c.Name != "kernel-core" && c.Name != "kernel-default" && c.Name != "kernel-uek" {
			continue
		}
		v := c.Version
		if i := strings.Index(v, ":"); i >= 0 {
			v = v[i+1:]
		}
		if newest == "" || cmpRPM(v, newest) > 0 {
			newest = v
		}
	}
	if newest == "" {
		return false, ""
	}
	run := running
	if arch := strings.LastIndex(run, "."); arch > 0 && strings.Contains(run[arch:], "x86_64") || strings.HasSuffix(run, ".aarch64") || strings.HasSuffix(run, ".i686") {
		run = run[:strings.LastIndex(run, ".")]
	}
	if cmpRPM(newest, run) > 0 {
		return true, "kernel en ejecución " + running + " < instalado " + newest
	}
	return false, ""
}

func cmpRPM(a, b string) int {
	v, err := semantic.Parse(a, "Red Hat")
	if err != nil {
		return 0
	}
	c, err := v.CompareStr(b)
	if err != nil {
		return 0
	}
	return c
}
