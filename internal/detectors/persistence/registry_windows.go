//go:build windows

package persistence

import (
	"context"
	"strings"

	"golang.org/x/sys/windows/registry"

	"server-analytic/internal/detectors"
)

var runKeys = []struct {
	root registry.Key
	name string
	path string
}{
	{registry.LOCAL_MACHINE, "HKLM", `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`},
	{registry.LOCAL_MACHINE, "HKLM", `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`},
	{registry.LOCAL_MACHINE, "HKLM", `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`},
	{registry.CURRENT_USER, "HKCU", `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`},
	{registry.CURRENT_USER, "HKCU", `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`},
}

// registryItems lee claves Run/RunOnce, Winlogon y servicios (solo lectura).
func registryItems(ctx context.Context, env *detectors.Env) []Item {
	var items []Item
	for _, rk := range runKeys {
		k, err := registry.OpenKey(rk.root, rk.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, _ := k.ReadValueNames(-1)
		for _, n := range names {
			v, _, err := k.GetStringValue(n)
			if err != nil {
				continue
			}
			it := Item{Rule: "SA-PERS-WIN-001", Mechanism: "run-key", Location: rk.name + `\` + rk.path + `\` + n, Target: v}
			classify(&it, nil, false)
			if strings.Contains(strings.ToLower(v), `\appdata\`) && len(it.Reasons) == 0 {
				it.Reasons = append(it.Reasons, reasonUnowned)
			}
			items = append(items, it)
		}
		k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, registry.QUERY_VALUE); err == nil {
		for name, def := range map[string]string{"Shell": "explorer.exe", "Userinit": `c:\windows\system32\userinit.exe,`} {
			v, _, err := k.GetStringValue(name)
			if err == nil && strings.ToLower(strings.TrimSpace(v)) != def {
				it := Item{Rule: "SA-PERS-WIN-004", Mechanism: "winlogon", Location: `HKLM\...\Winlogon\` + name, Target: v, Reasons: []string{reasonUnowned}, Severity: "high"}
				classify(&it, nil, false)
				items = append(items, it)
			}
		}
		k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`, registry.ENUMERATE_SUB_KEYS); err == nil {
		names, _ := k.ReadSubKeyNames(-1)
		for _, n := range names {
			if ctx.Err() != nil {
				break
			}
			sk, err := registry.OpenKey(k, n, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			img, _, _ := sk.GetStringValue("ImagePath")
			sk.Close()
			l := strings.ToLower(img)
			if img == "" || strings.Contains(l, `\windows\`) || strings.HasPrefix(l, `system32\`) || strings.Contains(l, `\program files`) {
				continue
			}
			it := Item{Rule: "SA-PERS-WIN-002", Mechanism: "service", Location: `HKLM\SYSTEM\CurrentControlSet\Services\` + n, Target: img, Reasons: []string{reasonUnowned}}
			classify(&it, nil, false)
			items = append(items, it)
		}
		k.Close()
	}
	for _, d := range append([]string{"/ProgramData/Microsoft/Windows/Start Menu/Programs/Startup"}, env.FS.Glob("/Users/*/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup")...) {
		ents, _ := env.FS.ReadDir(d)
		for _, e := range ents {
			if strings.EqualFold(e.Name(), "desktop.ini") {
				continue
			}
			items = append(items, Item{Rule: "SA-PERS-WIN-005", Mechanism: "startup-folder", Location: d + "/" + e.Name(), Target: e.Name(), Reasons: []string{reasonUnowned}})
		}
	}
	env.SkipCheck("persistence", "suscripciones WMI", "no hay un comando de solo lectura en la lista permitida para consultarlas")
	return items
}
