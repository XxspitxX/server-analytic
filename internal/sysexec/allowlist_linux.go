//go:build linux

package sysexec

import "time"

func minimalEnv() []string {
	return []string{"LANG=C", "LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
}

func defaultAllowlist() map[string]Spec {
	return map[string]Spec{
		"rpm-qa":        {Paths: []string{"/usr/bin/rpm", "/bin/rpm"}, Args: `-qa --qf \S+`, Timeout: 2 * time.Minute},
		"dpkg-query":    {Paths: []string{"/usr/bin/dpkg-query"}, Args: `-W -f=\S+`, Timeout: 2 * time.Minute},
		"systemctl":     {Paths: []string{"/usr/bin/systemctl", "/bin/systemctl"}, Args: `(list-unit-files|is-enabled \S+|is-active \S+)( --no-pager)?`},
		"nft":           {Paths: []string{"/usr/sbin/nft", "/sbin/nft"}, Args: `list ruleset`},
		"iptables-save": {Paths: []string{"/usr/sbin/iptables-save", "/sbin/iptables-save"}, Args: ``},
		"firewall-cmd":  {Paths: []string{"/usr/bin/firewall-cmd"}, Args: `--state|--list-all`},
		"ufw":           {Paths: []string{"/usr/sbin/ufw"}, Args: `status( verbose)?`},
	}
}
