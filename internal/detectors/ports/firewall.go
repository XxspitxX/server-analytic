package ports

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"server-analytic/internal/detectors"
)

// Firewall resume el estado del firewall local.
type Firewall struct {
	Known    bool            // se pudo determinar el estado
	Active   bool            // hay un firewall con política restrictiva activa
	Allowed  map[uint32]bool // puertos explícitamente permitidos
	AllowAll bool            // política por defecto ACCEPT (todo permitido)
	Source   string
}

// Allows indica si el puerto está permitido: true, false o nil (desconocido).
func (f Firewall) Allows(port uint32) *bool {
	t, fl := true, false
	if !f.Known {
		return nil
	}
	if !f.Active || f.AllowAll {
		return &t
	}
	if f.Allowed[port] {
		return &t
	}
	return &fl
}

var (
	reUFWActive = regexp.MustCompile(`(?m)^Status:\s+active`)
	reUFWAllow  = regexp.MustCompile(`(?m)^(\d+)(?:/(?:tcp|udp))?\s+(?:\(v6\)\s+)?ALLOW`)
	reIPTPolicy = regexp.MustCompile(`(?m)^:INPUT (ACCEPT|DROP|REJECT)`)
	reIPTAccept = regexp.MustCompile(`(?m)^-A INPUT .*--dports? ([\d,:]+).*-j ACCEPT`)
	reNFTInput  = regexp.MustCompile(`(?s)hook input priority \S+; policy (accept|drop);(.*?)\n\s*}`)
	reNFTDport  = regexp.MustCompile(`dport (\{[^}]*\}|\d+)\s+(?:ct state new\s+)?accept`)
)

// ParseUFW interpreta `ufw status`.
func ParseUFW(out string) Firewall {
	f := Firewall{Known: true, Allowed: map[uint32]bool{}, Source: "ufw"}
	if !reUFWActive.MatchString(out) {
		return f
	}
	f.Active = true
	for _, m := range reUFWAllow.FindAllStringSubmatch(out, -1) {
		if p, err := strconv.Atoi(m[1]); err == nil && p >= 0 && p <= 65535 {
			f.Allowed[uint32(p)] = true // #nosec G115 -- puerto validado 0..65535
		}
	}
	return f
}

// ParseIPTables interpreta `iptables-save`.
func ParseIPTables(out string) Firewall {
	f := Firewall{Known: true, Allowed: map[uint32]bool{}, Source: "iptables"}
	m := reIPTPolicy.FindStringSubmatch(out)
	if m == nil {
		f.Known = strings.TrimSpace(out) != ""
		return f
	}
	if m[1] == "ACCEPT" {
		// Política ACCEPT: solo bloquea si hay un DROP/REJECT final genérico.
		f.Active = regexp.MustCompile(`(?m)^-A INPUT -j (DROP|REJECT)`).MatchString(out)
	} else {
		f.Active = true
	}
	for _, mm := range reIPTAccept.FindAllStringSubmatch(out, -1) {
		addPorts(f.Allowed, mm[1], ",:")
	}
	return f
}

// ParseNFT interpreta `nft list ruleset`.
func ParseNFT(out string) Firewall {
	f := Firewall{Known: true, Allowed: map[uint32]bool{}, Source: "nftables"}
	for _, m := range reNFTInput.FindAllStringSubmatch(out, -1) {
		if m[1] == "drop" {
			f.Active = true
		}
		for _, d := range reNFTDport.FindAllStringSubmatch(m[2], -1) {
			addPorts(f.Allowed, strings.Trim(d[1], "{} "), ", -")
		}
	}
	return f
}

func addPorts(m map[uint32]bool, spec, seps string) {
	for _, part := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ' ' }) {
		lo, hi, rng := strings.Cut(part, ":")
		if !rng {
			lo, hi, rng = strings.Cut(part, "-")
		}
		a, err := strconv.Atoi(strings.TrimSpace(lo))
		if err != nil {
			continue
		}
		b := a
		if rng {
			if x, err := strconv.Atoi(strings.TrimSpace(hi)); err == nil {
				b = x
			}
		}
		if a < 0 || b > 65535 {
			continue
		}
		for p := a; p <= b; p++ {
			m[uint32(p)] = true // #nosec G115 -- puerto validado 0..65535
		}
	}
	_ = seps
}

// detectFirewall consulta el firewall local con comandos de solo lectura permitidos.
func detectFirewall(ctx context.Context, env *detectors.Env) Firewall {
	ex := env.Exec
	if ex == nil {
		return Firewall{}
	}
	switch env.Host.OSFamily {
	case "linux":
		if ex.Available("ufw") {
			if out, err := ex.Run(ctx, "ufw", "status"); err == nil {
				if f := ParseUFW(string(out)); f.Active {
					return f
				}
			}
		}
		if ex.Available("nft") {
			if out, err := ex.Run(ctx, "nft", "list", "ruleset"); err == nil && strings.TrimSpace(string(out)) != "" {
				if f := ParseNFT(string(out)); f.Active {
					return f
				}
			}
		}
		if ex.Available("iptables-save") {
			if out, err := ex.Run(ctx, "iptables-save"); err == nil {
				return ParseIPTables(string(out))
			}
		}
	case "windows":
		if out, err := ex.Run(ctx, "netsh-fw", "advfirewall", "show", "allprofiles", "state"); err == nil {
			s := strings.ToUpper(string(out))
			on := strings.Count(s, "ON")
			return Firewall{Known: true, Active: on >= 3, Allowed: map[uint32]bool{}, Source: "windows-firewall", AllowAll: on == 0}
		}
	case "darwin":
		if out, err := ex.Run(ctx, "socketfilterfw", "--getglobalstate"); err == nil {
			// El firewall de aplicaciones de macOS no filtra por puerto: si está activo, el
			// estado por puerto queda desconocido.
			if strings.Contains(string(out), "enabled") {
				return Firewall{Known: false, Source: "macos-alf"}
			}
			return Firewall{Known: true, Active: false, Source: "macos-alf"}
		}
	}
	return Firewall{}
}
