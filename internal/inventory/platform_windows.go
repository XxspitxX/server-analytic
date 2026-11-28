//go:build windows

package inventory

import (
	"context"
	"strings"

	"golang.org/x/sys/windows/registry"

	"server-analytic/internal/sysfs"
)

// uninstallKeys son las claves del registro con el software instalado.
var uninstallKeys = []struct {
	root registry.Key
	path string
}{
	{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`},
	{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
}

// platformPackages lee el software instalado del registro (solo lectura).
func platformPackages(ctx context.Context, _ *sysfs.FS) []Component {
	var out []Component
	seen := map[string]bool{}
	for _, uk := range uninstallKeys {
		k, err := registry.OpenKey(uk.root, uk.path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, _ := k.ReadSubKeyNames(-1)
		for _, n := range names {
			if ctx.Err() != nil {
				break
			}
			sk, err := registry.OpenKey(k, n, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			name, _, _ := sk.GetStringValue("DisplayName")
			ver, _, _ := sk.GetStringValue("DisplayVersion")
			pub, _, _ := sk.GetStringValue("Publisher")
			loc, _, _ := sk.GetStringValue("InstallLocation")
			sys, _, _ := sk.GetIntegerValue("SystemComponent")
			sk.Close()
			if name == "" || sys == 1 {
				continue
			}
			key := strings.ToLower(name) + "|" + ver
			if seen[key] {
				continue
			}
			seen[key] = true
			c := newComp(name, ver, "Windows", "", "os", `HKLM\`+uk.path+`\`+n)
			if pub != "" {
				p := pub
				c.OwnerPackage = &p
			}
			c.InstallDir = logicalWinDir(loc)
			out = append(out, c)
		}
		k.Close()
	}
	return out
}

// logicalWinDir convierte "C:\Program Files\App\" en la ruta lógica "/Program Files/App".
func logicalWinDir(s string) string {
	s = strings.TrimSpace(strings.Trim(s, `"`))
	if s == "" {
		return ""
	}
	if len(s) >= 2 && s[1] == ':' {
		s = s[2:]
	}
	s = strings.TrimRight(strings.ReplaceAll(s, `\`, "/"), "/")
	if s == "" || !strings.HasPrefix(s, "/") {
		return ""
	}
	return s
}
