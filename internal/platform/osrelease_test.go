package platform

import (
	"testing"

	"server-analytic/internal/sysfs"
)

func TestOSRelease(t *testing.T) {
	cases := []struct {
		fixture, family, eco, version string
	}{
		{"ubuntu-22.04", "debian", "Ubuntu:22.04:LTS", "22.04"},
		{"debian-12", "debian", "Debian:12", "12"},
		{"rocky-9", "rhel", "Rocky Linux:9", "9.4"},
		{"alma-8", "rhel", "AlmaLinux:8", "8.10"},
		{"rhel-7", "rhel", "Red Hat:enterprise_linux:7", "7.9"},
		{"centos-6", "rhel", "CentOS:6", "6.10"},
		{"ol-8", "oracle", "Oracle Linux:8", "8.9"},
		{"sles-15", "suse", "SUSE:Linux Enterprise Server 15 SP5", "15.5"},
		{"opensuse-leap-15", "suse", "openSUSE:Leap 15.5", "15.5"},
		{"alpine-3.20", "alpine", "Alpine:v3.20", "3.20.3"},
		{"amzn-2", "amazon", "Amazon Linux:2", "2"},
		{"amzn-2023", "amazon", "Amazon Linux:2023", "2023"},
		{"arch", "arch", "Arch Linux", ""},
		{"fedora-40", "rhel", "Fedora:40", "40"},
		{"unknown-distro", "generic", "", "1.0"},
	}
	for _, c := range cases {
		t.Run(c.fixture, func(t *testing.T) {
			d := ParseOSRelease(sysfs.Dir("../../testdata/osrelease/" + c.fixture))
			if d.Family != c.family {
				t.Errorf("family=%q want %q", d.Family, c.family)
			}
			if d.Ecosystem != c.eco {
				t.Errorf("ecosystem=%q want %q", d.Ecosystem, c.eco)
			}
			if d.VersionID != c.version {
				t.Errorf("version=%q want %q", d.VersionID, c.version)
			}
			if d.Name == "" {
				t.Error("name vacío")
			}
		})
	}
}
