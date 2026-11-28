package malintel

import (
	"fmt"
	"strings"

	"server-analytic/internal/vulndb"
	rs "server-analytic/pkg/reportschema"
)

// heuristicOnly indica que todas las coincidencias son heurísticas.
func heuristicOnly(ms []rs.MalwareMatch) bool {
	if len(ms) == 0 {
		return false
	}
	for _, m := range ms {
		if m.Confidence != rs.ConfidenceHeuristic {
			return false
		}
	}
	return true
}

// wholePackage indica que el registro marca el paquete entero como malicioso
// (introduced 0 sin fixed ni last_affected).
func wholePackage(r vulndb.Record) bool {
	for _, rg := range r.Ranges {
		intro0, end := false, false
		for _, e := range rg.Events {
			if e.Introduced == "0" {
				intro0 = true
			}
			if e.Fixed != "" || e.LastAffected != "" {
				end = true
			}
		}
		if intro0 && !end {
			return true
		}
	}
	return false
}

func ownerLabel(o rs.FileOwner) string {
	s := o.Name
	if o.Version != "" {
		s += " " + o.Version
	}
	switch {
	case o.Project != "":
		s += " (" + o.Project + ")"
	case o.Ecosystem != "":
		s += " (" + o.Ecosystem + ")"
	}
	return s
}

// Decide calcula el veredicto de un hallazgo de malware (research R6). Devuelve el
// veredicto, el motivo (español, sin comandos), la severidad final y la dependencia
// afectada cuando el veredicto es sobre una dependencia.
func Decide(ms []rs.MalwareMatch, owner rs.FileOwner, mal *vulndb.Match, origSeverity string) (verdict, reason, severity string, dep *rs.MalwareDependency) {
	if IsTest(ms) {
		return rs.VerdictRemove, "Es un archivo de prueba antivirus, no malware real: solo hay que retirarlo.", rs.SeverityInfo, nil
	}
	isDep := owner.Kind == rs.OwnerDependency || owner.Kind == rs.OwnerCache
	newDep := func() *rs.MalwareDependency {
		d := &rs.MalwareDependency{Ecosystem: owner.Ecosystem, Name: owner.Name, InstalledVersion: owner.Version}
		if owner.Project != "" {
			d.Projects = []string{owner.Project}
		}
		return d
	}
	if mal != nil && mal.Malicious {
		d := newDep()
		d.Imitates = mal.Imitates
		switch {
		case wholePackage(mal.Record):
			reason = fmt.Sprintf("El paquete %s figura entero como malicioso (%s) y no tiene versión limpia.", owner.Name, mal.ID)
			if mal.Imitates != "" {
				reason += fmt.Sprintf(" Probablemente imita a %s.", mal.Imitates)
			}
			return rs.VerdictRemoveDependency, reason, rs.SeverityCritical, d
		case mal.FixedVersion != "":
			d.CleanVersion = mal.FixedVersion
			d.Imitates = ""
			return rs.VerdictUpdateDependency, fmt.Sprintf("La versión instalada %s figura como maliciosa (%s); existe la versión limpia %s.", owner.Version, mal.ID, mal.FixedVersion), rs.SeverityCritical, d
		case len(mal.Versions) > 0:
			d.AffectedVersions = append([]string{}, mal.Versions...)
			d.Imitates = ""
			return rs.VerdictUpdateDependency, fmt.Sprintf("La versión instalada %s figura como comprometida (%s); use cualquier versión distinta de: %s.", owner.Version, mal.ID, strings.Join(mal.Versions, ", ")), rs.SeverityCritical, d
		}
		reason = fmt.Sprintf("El paquete %s figura como malicioso (%s) y no tiene versión limpia.", owner.Name, mal.ID)
		return rs.VerdictRemoveDependency, reason, rs.SeverityCritical, d
	}
	if owner.Kind == "" || owner.Kind == rs.OwnerNone || (!isDep && owner.Kind != rs.OwnerOSPackage) {
		return rs.VerdictRemove, "El archivo no pertenece a ningún paquete del sistema ni a ninguna dependencia instalada: es malware suelto.", origSeverity, nil
	}
	reinstall := rs.VerdictReinstallDependency
	what := "la dependencia"
	if owner.Kind == rs.OwnerOSPackage {
		reinstall, what = rs.VerdictReinstallPackage, "el paquete del sistema"
	}
	where := ""
	if owner.Kind == rs.OwnerCache {
		where = " Está en la caché global del gestor de paquetes y ningún proyecto lo usa directamente."
	}
	var d *rs.MalwareDependency
	if isDep {
		d = newDep()
	}
	switch owner.Integrity {
	case rs.IntegrityModified:
		return reinstall, fmt.Sprintf("Pertenece a %s %s, pero no coincide con el hash que registró su gestor de paquetes al instalarlo: fue modificado.%s", what, ownerLabel(owner), where), origSeverity, d
	case rs.IntegrityVerified:
		if heuristicOnly(ms) {
			return rs.VerdictNoAction, fmt.Sprintf("Pertenece a %s; el hash coincide con el registrado al instalarlo y el paquete no figura como malicioso.%s", ownerLabel(owner), where), rs.SeverityInfo, d
		}
		return reinstall, fmt.Sprintf("Pertenece a %s %s y coincide con lo instalado, pero contiene malware conocido: puede ser una versión maliciosa todavía no catalogada.%s", what, ownerLabel(owner), where), origSeverity, d
	}
	return reinstall, fmt.Sprintf("Pertenece a %s %s; su gestor no registró hashes, así que la pertenencia es no verificable.%s", what, ownerLabel(owner), where), origSeverity, d
}
