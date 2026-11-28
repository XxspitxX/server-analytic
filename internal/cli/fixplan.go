package cli

import (
	"context"
	"os"
	"strings"

	"server-analytic/internal/detectors"
	"server-analytic/internal/platform"
	"server-analytic/internal/report"
	rs "server-analytic/pkg/reportschema"
	"server-analytic/pkg/reportschema/fixplan"
)

// buildFixPlan arma el plan de soluciones del reporte (specs/003, US2): agrupa los hallazgos
// con el inventario (dueño de cada archivo) y fija el comando que copia el botón "Fix".
func buildFixPlan(r *rs.Report, env *detectors.Env, host platform.Host, outDir, dataDir string) *rs.FixPlan {
	var owners map[string]string
	if env != nil && env.Inventory != nil {
		if inv, err := env.Inventory.Get(context.Background()); err == nil && inv != nil {
			owners = inv.FileOwner
		}
	}
	fixes := fixplan.Build(r.Findings, owners, host.OSFamily, host.Family())
	markApplyable(fixes, host)
	for i := range fixes {
		fixes[i].FixCommand = fixCommand(fixes[i].ID, host.OSFamily, outDir, dataDir)
	}
	plan := fixplan.NewPlan(fixes)
	// Recapitulación (US4): contra el último análisis COMPLETO de este host que tenga plan. El
	// re-análisis de Apply nunca entra al historial, así que no lo falsea (research R7).
	if prev := previousComplete(dataDir, r.Host.HostID); prev != nil && prev.FixPlan != nil {
		id := prev.ScanID
		plan.PreviousScanID = &id
		plan.Recap = fixplan.Diff(prev.FixPlan.Fixes, plan.Fixes)
	}
	return plan
}

func previousComplete(dataDir, hostID string) *rs.Report {
	h := report.History(dataDir)
	for i := len(h) - 1; i >= 0; i-- {
		if h[i].Host.HostID == hostID && h[i].Status == rs.ScanComplete {
			return h[i]
		}
	}
	return nil
}

// fixCommand es la línea que el operador pega en la terminal del servidor. Depende de cómo se
// lanzó el análisis: run.sh/run.bat del paquete (SA_LAUNCHER) o el binario directamente.
func fixCommand(id, osFamily, outDir, dataDir string) string {
	switch os.Getenv("SA_LAUNCHER") {
	case "run.sh":
		return "sudo ./run.sh fix " + id
	case "run.bat":
		return "run.bat fix " + id
	}
	exe, err := os.Executable()
	if err != nil {
		exe = "server-analytic"
	}
	cmd := shellQuote(exe, osFamily) + " fix " + id + " --output-dir " + shellQuote(outDir, osFamily) +
		" --data-dir " + shellQuote(dataDir, osFamily)
	if osFamily == "windows" {
		return cmd
	}
	return "sudo " + cmd
}

func shellQuote(s, osFamily string) string {
	if !strings.ContainsAny(s, " \t'\"&;$`\\()") {
		return s
	}
	if osFamily == "windows" {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// markApplyable marca las soluciones que el modo Apply puede ejecutar en este host: acción
// implementada y familia verificada por su prueba de aplicación (constitución VII). El resto
// conserva su motivo de "solo guía".
func markApplyable(fixes []rs.Fix, host platform.Host) {
	fam := host.Family()
	for i := range fixes {
		if fixplan.Applyable(fixes[i].Action, fam) {
			fixes[i].Applyable = true
			fixes[i].GuideOnlyReason = ""
		}
	}
}
