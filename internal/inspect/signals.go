package inspect

import (
	"fmt"
	"path/filepath"
	"strings"

	rs "server-analytic/pkg/reportschema"
)

// Signal es un dato a favor (+) o en contra (−) de que el hallazgo sea malware real.
type Signal struct {
	ID        string `json:"id"`
	Direction string `json:"direction"` // + | -
	Weight    int    `json:"weight"`
	Decisive  bool   `json:"decisive,omitempty"`
	Text      string `json:"text"`
	Source    string `json:"source"` // report | live
}

// Suggestion es la sugerencia de veredicto, calculada con reglas fijas (research R8).
type Suggestion struct {
	Verdict string   `json:"verdict"` // confirmed | likely_false_positive | undecided
	Reasons []string `json:"reasons"`
}

// Veredictos sugeridos.
const (
	Confirmed           = "confirmed"
	LikelyFalsePositive = "likely_false_positive"
	Undecided           = "undecided"
)

var webParents = map[string]bool{"nginx": true, "apache2": true, "httpd": true, "php-fpm": true, "node": true, "java": true,
	"tomcat": true, "lighttpd": true, "caddy": true, "uwsgi": true, "gunicorn": true, "w3wp.exe": true}
var shells = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ash": true, "ksh": true, "cmd.exe": true, "powershell.exe": true}

func plus(id string, w int, src, text string) Signal {
	return Signal{ID: id, Direction: "+", Weight: w, Source: src, Text: text}
}
func minus(id string, w int, src, text string) Signal {
	return Signal{ID: id, Direction: "-", Weight: w, Source: src, Text: text}
}

// Signals calcula las señales del hallazgo y de la comprobación en vivo (tabla de research R8).
func Signals(f rs.Finding, r Result) []Signal {
	var out []Signal
	if mi := f.MalwareIntel; mi != nil {
		heurOnly := len(mi.Matches) > 0
		for _, m := range mi.Matches {
			switch m.Engine {
			case "hash":
				s := plus("hash_known", 0, "report", fmt.Sprintf("El hash coincide con malware conocido (%s).", nonEmpty(m.Family, m.Rule)))
				s.Decisive = true
				out = append(out, s)
				heurOnly = false
			case "package":
				s := plus("malicious_package", 0, "report", "La dependencia figura como paquete malicioso conocido ("+m.Rule+").")
				s.Decisive = true
				out = append(out, s)
				heurOnly = false
			case "yara":
				heurOnly = false
				if mi.Family != nil && mi.Family.Curated {
					out = append(out, plus("yara_family", 3, "report", "Coincide una regla YARA de una familia conocida ("+mi.Family.Name+")."))
				}
			}
			if m.Engine != "heuristic" && m.Engine != "hash" && m.Engine != "package" && m.Engine != "yara" {
				heurOnly = false
			}
		}
		if heurOnly {
			out = append(out, plus("heuristic_only", 1, "report", "Solo lo marcó una heurística (no hay hash ni regla de una familia conocida)."))
		}
	}
	path := ""
	if r.File != nil {
		path = r.File.Path
	}
	temp := path != "" && InTemp(path)
	for _, p := range r.Processes {
		if p.Deleted || InTemp(p.Exe) {
			temp = true
		}
	}
	if temp {
		out = append(out, plus("temp_exec", 3, "live", "Está o se ejecuta desde una carpeta temporal o desde un archivo borrado."))
	}
	if r.File != nil && r.File.Exists {
		if r.Owner == nil && r.OwnerKnown {
			out = append(out, plus("no_owner", 2, "live", "No pertenece a ningún paquete del sistema ni a ninguna dependencia conocida."))
		} else if r.Owner != nil {
			switch r.Owner.Integrity {
			case "modified":
				out = append(out, plus("modified", 3, "live", fmt.Sprintf("Pertenece a %s, pero el archivo está modificado respecto de lo que instaló el paquete.", ownerName(r.Owner))))
			case "ok":
				out = append(out, minus("owned_intact", 4, "live", fmt.Sprintf("Pertenece a %s y el archivo no está modificado.", ownerName(r.Owner))))
			}
		}
	}
	for _, c := range r.Network {
		if c.State == "ESTABLISHED" && c.PublicRemote {
			out = append(out, plus("public_conn", 2, "live", "Tiene una conexión establecida con una dirección pública ("+c.Remote+")."))
			break
		}
	}
	for _, c := range r.Network {
		if c.Exposed {
			out = append(out, plus("exposed_listen", 2, "live", "Escucha en "+c.Local+", fuera de loopback."))
			break
		}
	}
	for _, p := range r.Persistence {
		if r.Owner != nil && p.Owner != "" && p.Owner == r.Owner.Name {
			continue
		}
		out = append(out, plus("foreign_persistence", 2, "live", "Una entrada de persistencia lo arranca ("+p.Mechanism+": "+p.Location+")."))
		break
	}
	for _, p := range r.Processes {
		if suspiciousParents(p) {
			out = append(out, plus("suspicious_parents", 2, "live", fmt.Sprintf("Cadena de procesos sospechosa para el PID %d (%s).", p.PID, chain(p))))
			break
		}
	}
	if r.Signature.Status == "valid" {
		out = append(out, minus("signed", 3, "live", "Tiene una firma digital válida"+signer(r.Signature)+"."))
	}
	if b, ok := f.Evidence["test_fixture"].(bool); ok && b {
		out = append(out, minus("test_fixture", 3, "report", "Está en una carpeta de pruebas (testdata, fixtures)."))
	}
	if len(r.Processes) == 0 && len(r.Network) == 0 && len(r.Persistence) == 0 && !gap(r, "processes") {
		out = append(out, minus("no_activity", 1, "live", "Ningún proceso lo ejecuta, no tiene conexiones y nada lo arranca."))
	}
	return out
}

func gap(r Result, area string) bool {
	for _, g := range r.Incomplete {
		if g.Area == area || g.Area == "all" {
			return true
		}
	}
	return false
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func ownerName(o *rs.FileOwner) string {
	s := o.Name
	if o.Version != "" {
		s += " " + o.Version
	}
	if o.Kind != "" {
		s += " (" + o.Kind + ")"
	}
	return s
}

func signer(s Signature) string {
	if s.Signer != "" {
		return " de " + s.Signer
	}
	return ""
}

func base(p string) string { return strings.ToLower(filepath.Base(p)) }

func suspiciousParents(p Process) bool {
	name := strings.ToLower(p.Name)
	for _, pa := range p.Parents {
		pn := strings.ToLower(pa.Name)
		if shells[name] && webParents[pn] {
			return true
		}
		if (pn == "cron" || pn == "crond") && (name == "curl" || name == "wget" || base(p.Exe) == "curl" || base(p.Exe) == "wget") {
			return true
		}
	}
	return false
}

func chain(p Process) string {
	parts := []string{p.Name}
	for _, pa := range p.Parents {
		parts = append([]string{pa.Name}, parts...)
	}
	return strings.Join(parts, " → ")
}

// Suggest aplica los umbrales de research R8.
func Suggest(ss []Signal) Suggestion {
	total, minus4, plus3 := 0, false, false
	var reasons []string
	for _, s := range ss {
		if s.Decisive {
			return Suggestion{Verdict: Confirmed, Reasons: []string{s.Text}}
		}
		if s.Direction == "+" {
			total += s.Weight
			if s.Weight >= 3 {
				plus3 = true
			}
		} else {
			total -= s.Weight
			if s.Weight >= 4 {
				minus4 = true
			}
		}
		reasons = append(reasons, fmt.Sprintf("%s%d: %s", s.Direction, s.Weight, s.Text))
	}
	switch {
	case total >= 4 && !minus4:
		return Suggestion{Verdict: Confirmed, Reasons: append([]string{fmt.Sprintf("Las señales a favor suman %d.", total)}, reasons...)}
	case total <= -3 && !plus3:
		return Suggestion{Verdict: LikelyFalsePositive, Reasons: append([]string{fmt.Sprintf("Las señales en contra pesan más (total %d).", total)}, reasons...)}
	default:
		return Suggestion{Verdict: Undecided, Reasons: append([]string{fmt.Sprintf("Las señales no alcanzan para decidir (total %d): revise la evidencia.", total)}, reasons...)}
	}
}
