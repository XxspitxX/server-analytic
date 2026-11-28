//go:build windows

package patchlevel

import "golang.org/x/sys/windows/registry"

func windowsRebootPending() (bool, string) {
	for _, k := range []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`,
	} {
		if key, err := registry.OpenKey(registry.LOCAL_MACHINE, k, registry.QUERY_VALUE); err == nil {
			key.Close()
			return true, `HKLM\` + k
		}
	}
	return false, ""
}
