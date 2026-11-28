package platform

import (
	"bufio"
	"bytes"
	"regexp"
	"strings"

	"server-analytic/internal/sysfs"
)

// Distro describe la distribución Linux detectada.
type Distro struct {
	ID        string // ID de os-release (ubuntu, rocky, ...)
	Name      string // nombre legible
	VersionID string
	Pretty    string
	Family    string // debian|rhel|suse|alpine|arch|amazon|oracle|generic
	Ecosystem string // ecosistema OSV (o propio para fuentes no-OSV); "" en modo genérico
	Major     string
}

var reRelease = regexp.MustCompile(`(?i)^(.*?) release ([0-9][0-9.]*)`)

// ParseOSRelease lee /etc/os-release (con fallback a /etc/redhat-release,
// /etc/debian_version y /etc/alpine-release) y clasifica la distribución.
func ParseOSRelease(fs *sysfs.FS) Distro {
	kv := map[string]string{}
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if b, err := fs.ReadFileMax(p, 1<<16); err == nil {
			kv = parseKV(b)
			break
		}
	}
	d := Distro{ID: strings.ToLower(kv["ID"]), Name: kv["NAME"], VersionID: kv["VERSION_ID"], Pretty: kv["PRETTY_NAME"]}
	idLike := strings.ToLower(kv["ID_LIKE"])
	if d.ID == "" {
		if b, err := fs.ReadFileMax("/etc/redhat-release", 4096); err == nil {
			if m := reRelease.FindStringSubmatch(strings.TrimSpace(string(b))); m != nil {
				d.Name, d.VersionID, d.Pretty = strings.TrimSpace(m[1]), m[2], strings.TrimSpace(string(b))
				switch {
				case strings.Contains(strings.ToLower(m[1]), "centos"):
					d.ID = "centos"
				case strings.Contains(strings.ToLower(m[1]), "red hat"):
					d.ID = "rhel"
				default:
					d.ID = "rhel-like"
				}
			}
		} else if b, err := fs.ReadFileMax("/etc/debian_version", 256); err == nil {
			d.ID, d.Name, d.VersionID = "debian", "Debian GNU/Linux", strings.TrimSpace(string(b))
		} else if b, err := fs.ReadFileMax("/etc/alpine-release", 256); err == nil {
			d.ID, d.Name, d.VersionID = "alpine", "Alpine Linux", strings.TrimSpace(string(b))
		}
	}
	if d.Name == "" {
		d.Name = d.ID
	}
	if d.Pretty == "" {
		d.Pretty = strings.TrimSpace(d.Name + " " + d.VersionID)
	}
	d.Major = strings.SplitN(d.VersionID, ".", 2)[0]
	classify(&d, idLike)
	return d
}

func classify(d *Distro, idLike string) {
	v, major := d.VersionID, d.Major
	switch d.ID {
	case "debian":
		d.Family, d.Ecosystem = "debian", "Debian:"+major
	case "ubuntu":
		d.Family = "debian"
		mm := majorMinor(v)
		d.Ecosystem = "Ubuntu:" + mm
		if isUbuntuLTS(mm) {
			d.Ecosystem += ":LTS"
		}
	case "rocky":
		d.Family, d.Ecosystem = "rhel", "Rocky Linux:"+major
	case "almalinux":
		d.Family, d.Ecosystem = "rhel", "AlmaLinux:"+major
	case "rhel":
		d.Family, d.Ecosystem = "rhel", "Red Hat:enterprise_linux:"+major
	case "centos":
		d.Family, d.Ecosystem = "rhel", "CentOS:"+major
	case "fedora":
		d.Family, d.Ecosystem = "rhel", "Fedora:"+major
	case "ol":
		d.Family, d.Ecosystem = "oracle", "Oracle Linux:"+major
	case "sles", "sled", "sles_sap":
		d.Family = "suse"
		d.Ecosystem = "SUSE:" + suseProduct(d)
	case "opensuse-leap", "opensuse":
		d.Family, d.Ecosystem = "suse", "openSUSE:Leap "+v
	case "opensuse-tumbleweed":
		d.Family, d.Ecosystem = "suse", "openSUSE:Tumbleweed"
	case "alpine":
		d.Family, d.Ecosystem = "alpine", "Alpine:v"+majorMinor(v)
	case "amzn":
		d.Family, d.Ecosystem = "amazon", "Amazon Linux:"+major
	case "arch", "archarm", "manjaro", "endeavouros":
		d.Family, d.Ecosystem = "arch", "Arch Linux"
	default:
		// Derivadas: se clasifica la familia por ID_LIKE pero sin ecosistema propio.
		switch {
		case strings.Contains(idLike, "debian") || strings.Contains(idLike, "ubuntu"):
			d.Family = "debian"
		case strings.Contains(idLike, "rhel") || strings.Contains(idLike, "fedora") || strings.Contains(idLike, "centos"):
			d.Family = "rhel"
		case strings.Contains(idLike, "suse"):
			d.Family = "suse"
		case strings.Contains(idLike, "arch"):
			d.Family = "arch"
		default:
			d.Family = "generic"
		}
		if d.ID != "rhel-like" {
			// Distribución no reconocida: modo genérico para lo dependiente de la distro.
			d.Family = "generic"
		}
	}
}

func suseProduct(d *Distro) string {
	// "SUSE Linux Enterprise Server 15 SP5"
	p := strings.TrimSpace(d.Pretty)
	if strings.HasPrefix(p, "SUSE ") {
		return strings.TrimPrefix(p, "SUSE ")
	}
	return "Linux Enterprise Server " + d.VersionID
}

func majorMinor(v string) string {
	parts := strings.Split(v, ".")
	if len(parts) >= 2 {
		return parts[0] + "." + parts[1]
	}
	return v
}

func isUbuntuLTS(mm string) bool {
	parts := strings.Split(mm, ".")
	return len(parts) == 2 && parts[1] == "04" && len(parts[0]) == 2 && (parts[0][1]-'0')%2 == 0
}

func parseKV(b []byte) map[string]string {
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		m[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return m
}
