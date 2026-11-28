// Package hardening evalúa reglas declarativas de configuración segura (FR-014) definidas
// en internal/rules/packs.
package hardening

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"server-analytic/internal/detectors"
	"server-analytic/internal/findings"
	"server-analytic/internal/remediation"
	"server-analytic/internal/rules"
	rs "server-analytic/pkg/reportschema"
)

// Resultado de evaluar una regla.
const (
	Pass = "pass"
	Fail = "fail"
	Skip = "skip"
)

// Result es el resultado de una regla.
type Result struct {
	Status   string
	Target   string
	Expected string
	Actual   string
	Reason   string
}

// Detector de hardening.
type Detector struct {
	// Rules permite inyectar reglas (pruebas); nil = reglas embebidas.
	Rules []rules.Rule
}

// Domain implementa detectors.Detector.
func (Detector) Domain() string { return rs.DomainHardening }

// Applicable implementa detectors.Detector.
func (Detector) Applicable(*detectors.Env) (bool, string) { return true, "" }

// Applies indica si una regla aplica al host.
func Applies(r rules.Rule, env *detectors.Env) bool {
	a := r.AppliesTo
	if a.OSFamily != "" && a.OSFamily != env.Host.OSFamily {
		return false
	}
	if len(a.DistroFamily) > 0 {
		ok := false
		for _, f := range a.DistroFamily {
			if f == env.Host.Distro.Family {
				ok = true
			}
		}
		return ok
	}
	return true
}

// Run implementa detectors.Detector.
func (d Detector) Run(ctx context.Context, env *detectors.Env, emit detectors.Emitter) error {
	rl := d.Rules
	if rl == nil {
		var err error
		if rl, err = rules.All(); err != nil {
			return err
		}
	}
	var applicable []rules.Rule
	for _, r := range rl {
		if Applies(r, env) {
			applicable = append(applicable, r)
		}
	}
	total := len(applicable)
	emit.Progress(0, &total)
	for i, r := range applicable {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		res := Evaluate(ctx, env, r)
		emit.Progress(i+1, &total)
		if res.Status == Skip && res.Reason == "privilege" {
			env.SkipCheck(rs.DomainHardening, r.ID+" "+res.Target, "requiere privilegios de administrador")
		}
		if res.Status != Fail {
			continue
		}
		emit.Finding(build(env, r, res))
	}
	// spec 011 US4: clases nuevas por lectura de archivos (sin red): TLS, servidor web, contenedores.
	scanTLS(ctx, env, emit)
	scanWeb(ctx, env, emit)
	scanContainers(ctx, env, emit)
	return nil
}

func build(env *detectors.Env, r rules.Rule, res Result) rs.Finding {
	refs := []rs.Reference{}
	if r.CISRef != "" {
		refs = append(refs, rs.Reference{Type: "cis", ID: r.CISRef})
	}
	return env.Build(findings.Spec{
		RuleID: r.ID, Domain: rs.DomainHardening, Category: "Configuración insegura",
		Title: r.Title, Severity: r.Severity, Risk: r.Risk,
		EvidenceKey: r.ID + "|" + res.Target,
		Evidence: map[string]any{
			"control_ref": r.CISRef, "check_type": r.Check.Type, "target": res.Target,
			"expected": res.Expected, "actual": truncate(res.Actual, 300),
		},
		Exposure:   rs.ExposureNone,
		References: refs,
	}, remediation.Vars{"Target": res.Target, "Actual": truncate(res.Actual, 120), "Expected": res.Expected})
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// Evaluate ejecuta la verificación de una regla.
func Evaluate(ctx context.Context, env *detectors.Env, r rules.Rule) Result {
	c := r.Check
	switch c.Type {
	case "file_regex":
		return fileRegex(env, c)
	case "file_perm":
		return filePerm(env, c)
	case "sysctl":
		return sysctl(env, c)
	case "service_state":
		return serviceState(env, c)
	case "plist_value":
		return plistValue(env, c)
	case "registry_value":
		return registryValue(c)
	case "command_output":
		return commandOutput(ctx, env, c)
	case "package_absent", "package_present":
		return packages(ctx, env, c)
	case "mount_option":
		return mountOption(env, c)
	}
	return Result{Status: Skip, Reason: "tipo de verificación desconocido: " + c.Type}
}

func missing(c rules.Check, target string) Result {
	switch c.Missing {
	case "fail":
		return Result{Status: Fail, Target: target, Expected: c.Expect, Actual: "(no existe)"}
	case "pass":
		return Result{Status: Pass, Target: target}
	}
	return Result{Status: Skip, Target: target, Reason: "no existe"}
}

func compare(actual string, c rules.Check) bool {
	exp := c.Expect
	switch c.Op {
	case "", "eq":
		return strings.EqualFold(strings.TrimSpace(actual), exp)
	case "ne":
		return !strings.EqualFold(strings.TrimSpace(actual), exp)
	case "in":
		for _, v := range c.Values {
			if strings.EqualFold(strings.TrimSpace(actual), v) {
				return true
			}
		}
		return false
	case "ge", "le":
		a, err1 := strconv.ParseFloat(strings.TrimSpace(actual), 64)
		e, err2 := strconv.ParseFloat(exp, 64)
		if err1 != nil || err2 != nil {
			return false
		}
		if c.Op == "ge" {
			return a >= e
		}
		return a <= e
	}
	return false
}

func expectedText(c rules.Check) string {
	switch c.Op {
	case "ne":
		return "distinto de " + c.Expect
	case "ge":
		return ">= " + c.Expect
	case "le":
		return "<= " + c.Expect
	case "in":
		return strings.Join(c.Values, " | ")
	}
	return c.Expect
}

func fmtMode(m uint32) string { return fmt.Sprintf("%04o", m) }
