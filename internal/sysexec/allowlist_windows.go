//go:build windows

package sysexec

func minimalEnv() []string {
	return []string{`SystemRoot=C:\Windows`, `PATH=C:\Windows\System32`}
}

func defaultAllowlist() map[string]Spec {
	return map[string]Spec{
		"auditpol":   {Paths: []string{`C:\Windows\System32\auditpol.exe`}, Args: `/get /category:\*`},
		"netsh-fw":   {Paths: []string{`C:\Windows\System32\netsh.exe`}, Args: `advfirewall show allprofiles( state)?`},
		"manage-bde": {Paths: []string{`C:\Windows\System32\manage-bde.exe`}, Args: `-status( [A-Z]:)?`},
	}
}
