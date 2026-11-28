package apply

import (
	"errors"
	"strings"

	rs "server-analytic/pkg/reportschema"
	"server-analytic/pkg/reportschema/fixplan"
)

// Step es un comando de una acción: argv con la ruta absoluta del binario, sin shell.
type Step struct {
	Argv []string
}

// ErrGuideOnly indica que la acción no se aplica desde la herramienta en esta versión.
var ErrGuideOnly = errors.New("guide only")

// Supported indica si una acción es aplicable en una familia (implementada y verificada).
// La tabla vive en pkg/reportschema/fixplan para que el análisis la consulte sin depender de
// este paquete.
func Supported(action, family string) bool { return fixplan.Applyable(action, family) }

// packageSteps arma el argv de upgrade/reinstall para la familia (los binarios se resuelven a
// ruta absoluta con look).
func packageSteps(action, family, pkg string, look func(string) (string, error)) ([]Step, error) {
	up := action == rs.FixUpgrade
	bin := func(names ...string) (string, error) { return resolveBinary(look, names...) }
	switch family {
	case "debian":
		apt, err := bin("apt-get")
		if err != nil {
			return nil, err
		}
		// Sin terminal (stdin /dev/null), dpkg aborta en la pregunta de un archivo de
		// configuración modificado: se conserva el del operador (confold) o el valor por
		// defecto del paquete cuando no se tocó (confdef).
		conf := []string{"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
		last := append(append([]string{apt}, conf...), "install", "-y", "--reinstall", pkg)
		if up {
			last = append(append([]string{apt}, conf...), "install", "-y", "--only-upgrade", pkg)
		}
		return []Step{{Argv: []string{apt, "update"}}, {Argv: last}}, nil
	case "rhel", "oracle", "amazon", "fedora":
		mgr, err := bin("dnf", "yum")
		if err != nil {
			return nil, err
		}
		verb := "reinstall"
		if up {
			verb = "upgrade"
		}
		return []Step{{Argv: []string{mgr, "-y", verb, pkg}}}, nil
	case "suse":
		z, err := bin("zypper")
		if err != nil {
			return nil, err
		}
		if up {
			return []Step{{Argv: []string{z, "--non-interactive", "update", pkg}}}, nil
		}
		return []Step{{Argv: []string{z, "--non-interactive", "install", "-f", pkg}}}, nil
	case "alpine":
		apk, err := bin("apk")
		if err != nil {
			return nil, err
		}
		verb := "fix"
		if up {
			verb = "upgrade"
		}
		return []Step{{Argv: []string{apk, "update"}}, {Argv: []string{apk, verb, pkg}}}, nil
	case "arch":
		p, err := bin("pacman")
		if err != nil {
			return nil, err
		}
		// Arch no admite actualizaciones parciales: -Syu actualiza el sistema junto con el paquete.
		return []Step{{Argv: []string{p, "-Syu", "--noconfirm", pkg}}}, nil
	case "darwin":
		b, err := bin("brew")
		if err != nil {
			return nil, err
		}
		verb := "reinstall"
		if up {
			verb = "upgrade"
		}
		return []Step{{Argv: []string{b, verb, pkg}}}, nil
	case "windows":
		if !up {
			return nil, ErrGuideOnly
		}
		w, err := bin("winget")
		if err != nil {
			return nil, err
		}
		return []Step{{Argv: []string{w, "upgrade", "--id", pkg, "--exact", "--silent", "--accept-source-agreements", "--accept-package-agreements"}}}, nil
	}
	return nil, ErrGuideOnly
}

// essential son paquetes cuyo cambio puede afectar el arranque o el acceso remoto: Apply
// muestra una advertencia de impacto adicional (salvaguarda 9).
var essential = []string{"libc6", "glibc", "musl", "linux-image", "kernel", "openssh", "systemd", "sudo", "pam", "dbus"}

func isEssential(pkg string) bool {
	p := strings.ToLower(pkg)
	for _, e := range essential {
		if p == e || strings.HasPrefix(p, e+"-") || strings.HasPrefix(p, e) && strings.ContainsAny(p[len(e):], "-.0123456789") {
			return true
		}
	}
	return false
}
