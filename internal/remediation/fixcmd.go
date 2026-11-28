package remediation

import (
	"fmt"
	"strings"

	"server-analytic/internal/safeargs"
)

// FixCommand genera el comando de actualización propio del ecosistema (función pura, sin
// E/S; la comparten appdeps y malware). Solo se arma con un nombre y una versión que pasan
// safeargs: si no validan devuelve "" y el paso de la guía sale sin comando (S5).
// manifest es el nombre del archivo de dependencias; flutter indica que el proyecto Pub es
// de Flutter (pubspec.yaml declara flutter en dependencies).
func FixCommand(eco, name, fixed, manifest string, flutter bool) string {
	if !safeargs.Package(name) || (fixed != "" && !safeargs.Version(fixed)) {
		return ""
	}
	if fixed == "" {
		fixed = "<versión corregida>"
	}
	switch eco {
	case "npm":
		if manifest == "yarn.lock" {
			return fmt.Sprintf("yarn upgrade %s@%s", name, fixed)
		}
		if manifest == "pnpm-lock.yaml" {
			return fmt.Sprintf("pnpm update %s@%s", name, fixed)
		}
		return fmt.Sprintf("npm install %s@%s", name, fixed)
	case "PyPI":
		if manifest == "poetry.lock" {
			return fmt.Sprintf("poetry add '%s>=%s'", name, fixed)
		}
		return fmt.Sprintf("pip install '%s>=%s'", name, fixed)
	case "Go":
		if name == "stdlib" {
			return fmt.Sprintf("recompilar el binario con Go %s o posterior", fixed)
		}
		return fmt.Sprintf("go get %s@v%s && go mod tidy", name, strings.TrimPrefix(fixed, "v"))
	case "Pub":
		if flutter {
			return fmt.Sprintf("flutter pub upgrade %s", name)
		}
		return fmt.Sprintf("dart pub upgrade %s", name)
	case "Maven":
		parts := strings.SplitN(name, ":", 2)
		if len(parts) == 2 {
			return fmt.Sprintf("mvn versions:use-dep-version -Dincludes=%s:%s -DdepVersion=%s", parts[0], parts[1], fixed)
		}
	case "RubyGems":
		return fmt.Sprintf("bundle update %s", name)
	case "Packagist":
		return fmt.Sprintf("composer require %s:^%s", name, fixed)
	case "NuGet":
		return fmt.Sprintf("dotnet add package %s --version %s", name, fixed)
	case "crates.io":
		return fmt.Sprintf("cargo update -p %s --precise %s", name, fixed)
	}
	return fmt.Sprintf("actualizar %s a %s", name, fixed)
}

// RemoveCommand genera el comando para quitar una dependencia del proyecto (veredicto
// "Quitar la dependencia"). Misma validación que FixCommand.
func RemoveCommand(eco, name, manifest string, flutter bool) string {
	if !safeargs.Package(name) {
		return ""
	}
	switch eco {
	case "npm":
		if manifest == "yarn.lock" {
			return "yarn remove " + name
		}
		if manifest == "pnpm-lock.yaml" {
			return "pnpm remove " + name
		}
		return "npm uninstall " + name
	case "PyPI":
		if manifest == "poetry.lock" {
			return "poetry remove " + name
		}
		return "pip uninstall " + name
	case "Go":
		return fmt.Sprintf("go get %s@none && go mod tidy", name)
	case "Pub":
		if flutter {
			return "flutter pub remove " + name
		}
		return "dart pub remove " + name
	case "RubyGems":
		return "bundle remove " + name
	case "Packagist":
		return "composer remove " + name
	case "NuGet":
		return "dotnet remove package " + name
	case "crates.io":
		return "cargo remove " + name
	}
	return "quitar " + name + " del archivo de dependencias del proyecto"
}
