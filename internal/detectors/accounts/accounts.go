// Package accounts revisa cuentas y privilegios (FR-013).
package accounts

import (
	"context"
	"fmt"

	"server-analytic/internal/detectors"
	"server-analytic/internal/findings"
	"server-analytic/internal/remediation"
	rs "server-analytic/pkg/reportschema"
)

// Issue es un problema de cuenta.
type Issue struct {
	Rule     string
	Account  string
	Kind     string // uid0, empty_password, nopasswd_sudo, weak_key, service_shell, guest_enabled, admin_member, passwd_notreqd
	Source   string
	Detail   string
	Severity string
}

// Detector de cuentas.
type Detector struct{}

// Domain implementa detectors.Detector.
func (Detector) Domain() string { return rs.DomainAccounts }

// Applicable implementa detectors.Detector.
func (Detector) Applicable(*detectors.Env) (bool, string) { return true, "" }

// Run implementa detectors.Detector.
func (Detector) Run(ctx context.Context, env *detectors.Env, emit detectors.Emitter) error {
	var issues []Issue
	switch env.Host.OSFamily {
	case "windows":
		issues = windowsIssues(ctx, env)
	case "darwin":
		issues = darwinIssues(ctx, env)
	default:
		issues = linuxIssues(env)
	}
	n := len(issues)
	emit.Progress(n, &n)
	for _, is := range issues {
		emit.Finding(build(env, is))
	}
	return nil
}

var kindText = map[string]string{ // #nosec G101 -- textos descriptivos, no credenciales
	"uid0": "cuenta con UID 0 distinta de root", "empty_password": "cuenta sin contraseña",
	"nopasswd_sudo": "sudo sin contraseña con privilegios totales", "weak_key": "llave SSH débil",
	"service_shell": "cuenta de servicio con shell interactivo", "guest_enabled": "cuenta de invitado habilitada",
	"admin_member": "miembro del grupo de administradores", "passwd_notreqd": "cuenta que no requiere contraseña",
	"default_password": "cuenta con una contraseña por defecto conocida",
}

// riskText da un riesgo explícito a los tipos que lo necesitan (si no, se usa el título).
var riskText = map[string]string{
	"default_password": "La cuenta conserva una contraseña por defecto conocida: cualquiera que " +
		"conozca ese default puede entrar. Cambie la contraseña de inmediato por una única y robusta.",
}

func build(env *detectors.Env, is Issue) rs.Finding {
	ev := map[string]any{"account": is.Account, "issue": is.Kind, "source": is.Source}
	if is.Detail != "" {
		ev["detail"] = is.Detail
	}
	return env.Build(findings.Spec{
		RuleID: is.Rule, Domain: rs.DomainAccounts, Category: "Cuentas y privilegios",
		Title:       fmt.Sprintf("%s: %s", kindText[is.Kind], is.Account),
		Severity:    is.Severity,
		Risk:        riskText[is.Kind], // vacío → env.Build usa el título
		EvidenceKey: is.Kind + "|" + is.Account + "|" + is.Source + "|" + is.Detail,
		Evidence:    ev,
		Exposure:    rs.ExposureNone,
	}, remediation.Vars{"Account": is.Account, "Source": is.Source, "Detail": is.Detail})
}
