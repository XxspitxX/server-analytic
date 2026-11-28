//go:build darwin

package sysexec

func minimalEnv() []string {
	return []string{"LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
}

func defaultAllowlist() map[string]Spec {
	return map[string]Spec{
		"lsof-listen":             {Paths: []string{"/usr/sbin/lsof"}, Args: `-nP -iTCP -sTCP:LISTEN`},
		"ioreg-uuid":              {Paths: []string{"/usr/sbin/ioreg"}, Args: `-rd1 -c IOPlatformExpertDevice`},
		"dscl-admin":              {Paths: []string{"/usr/bin/dscl"}, Args: `\. -read /Groups/admin( GroupMembership)?`},
		"defaults":                {Paths: []string{"/usr/bin/defaults"}, Args: `read \S+( \S+)?`},
		"csrutil":                 {Paths: []string{"/usr/bin/csrutil"}, Args: `status`},
		"spctl":                   {Paths: []string{"/usr/sbin/spctl"}, Args: `--status`},
		"fdesetup":                {Paths: []string{"/usr/bin/fdesetup"}, Args: `status`},
		"socketfilterfw":          {Paths: []string{"/usr/libexec/ApplicationFirewall/socketfilterfw"}, Args: `--getglobalstate`},
		"systemsetup-remotelogin": {Paths: []string{"/usr/sbin/systemsetup"}, Args: `-getremotelogin`},
		// Comprobación en vivo de la consola (spec 008): firma de un archivo, solo lectura. La ruta
		// va como un argumento separado (puede tener espacios).
		"codesign-verify": {Paths: []string{"/usr/bin/codesign"}, Args: `--verify --strict /.+`},
		"spctl-assess":    {Paths: []string{"/usr/sbin/spctl"}, Args: `-a -vv -t exec /.+`},
	}
}
