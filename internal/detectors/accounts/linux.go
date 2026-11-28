package accounts

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"path"
	"strconv"
	"strings"

	"server-analytic/internal/detectors"
	rs "server-analytic/pkg/reportschema"
)

var interactiveShells = map[string]bool{"/bin/bash": true, "/bin/sh": true, "/usr/bin/bash": true, "/bin/zsh": true, "/usr/bin/zsh": true, "/bin/dash": true, "/usr/bin/fish": true, "/bin/ksh": true}

// cuentas de servicio que legítimamente tienen shell.
var serviceShellOK = map[string]bool{"root": true, "sync": true, "postgres": true, "git": true}

func linuxIssues(env *detectors.Env) []Issue {
	fs := env.FS
	var out []Issue
	homes := map[string]string{}
	if b, err := fs.ReadFileMax("/etc/passwd", 8<<20); err == nil {
		minUID := 1000
		if defs, err := fs.ReadFileMax("/etc/login.defs", 1<<20); err == nil {
			for _, l := range strings.Split(string(defs), "\n") {
				if f := strings.Fields(l); len(f) == 2 && f[0] == "UID_MIN" {
					if v, err := strconv.Atoi(f[1]); err == nil {
						minUID = v
					}
				}
			}
		}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Split(line, ":")
			if len(f) < 7 || strings.HasPrefix(line, "#") {
				continue
			}
			user, uid, home, shell := f[0], f[2], f[5], f[6]
			homes[user] = home
			if uid == "0" && user != "root" {
				out = append(out, Issue{Rule: "SA-ACCT-LNX-001", Account: user, Kind: "uid0", Source: "/etc/passwd", Severity: rs.SeverityCritical})
			}
			if f[1] == "" {
				out = append(out, Issue{Rule: "SA-ACCT-LNX-002", Account: user, Kind: "empty_password", Source: "/etc/passwd", Severity: rs.SeverityHigh})
			}
			if n, err := strconv.Atoi(uid); err == nil && n > 0 && n < minUID && interactiveShells[shell] && !serviceShellOK[user] {
				out = append(out, Issue{Rule: "SA-ACCT-LNX-005", Account: user, Kind: "service_shell", Source: "/etc/passwd", Detail: shell, Severity: rs.SeverityLow})
			}
		}
	}
	if b, err := fs.ReadFileMax("/etc/shadow", 8<<20); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Split(line, ":")
			if len(f) < 2 || f[0] == "" {
				continue
			}
			if f[1] == "" {
				out = append(out, Issue{Rule: "SA-ACCT-LNX-002", Account: f[0], Kind: "empty_password", Source: "/etc/shadow", Severity: rs.SeverityHigh})
			} else if isDefaultHash(f[1]) {
				// spec 011 US2 (FR-004): hash de credencial por defecto conocido, por comparación
				// exacta (no cracking). El hash NUNCA se incluye en la evidencia (Principio VII).
				out = append(out, Issue{Rule: "SA-ACCT-LNX-006", Account: f[0], Kind: "default_password", Source: "/etc/shadow", Severity: rs.SeverityCritical})
			}
		}
	} else if fs.Exists("/etc/shadow") {
		env.SkipCheck(rs.DomainAccounts, "/etc/shadow (contraseñas vacías)", "requiere privilegios de administrador")
	}
	sudoFiles := append([]string{"/etc/sudoers"}, fs.Glob("/etc/sudoers.d/*")...)
	for _, sf := range sudoFiles {
		b, err := fs.ReadFileMax(sf, 1<<20)
		if err != nil {
			if fs.Exists(sf) {
				env.SkipCheck(rs.DomainAccounts, sf, "requiere privilegios de administrador")
			}
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			l := strings.TrimSpace(line)
			if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "Defaults") {
				continue
			}
			if strings.Contains(l, "NOPASSWD") && strings.Contains(strings.ReplaceAll(l, " ", ""), "NOPASSWD:ALL") {
				who := strings.Fields(l)[0]
				out = append(out, Issue{Rule: "SA-ACCT-LNX-003", Account: who, Kind: "nopasswd_sudo", Source: sf, Detail: l, Severity: rs.SeverityMedium})
			}
		}
	}
	for user, home := range homes {
		for _, kf := range fs.Glob(path.Join(home, ".ssh", "authorized_keys*")) {
			b, err := fs.ReadFileMax(kf, 1<<20)
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(b), "\n") {
				if weak, why, fp := weakKey(line); weak {
					out = append(out, Issue{Rule: "SA-ACCT-LNX-004", Account: user, Kind: "weak_key", Source: kf, Detail: why + " " + fp, Severity: rs.SeverityMedium})
				}
			}
		}
	}
	return out
}

// weakKey detecta llaves ssh-dss o RSA < 2048 bits. Devuelve motivo y huella SHA256.
func weakKey(line string) (bool, string, string) {
	f := strings.Fields(strings.TrimSpace(line))
	for i, tok := range f {
		if tok == "ssh-dss" || tok == "ssh-rsa" {
			if i+1 >= len(f) {
				return false, "", ""
			}
			raw, err := base64.StdEncoding.DecodeString(f[i+1])
			if err != nil {
				return false, "", ""
			}
			sum := sha256.Sum256(raw)
			fp := "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(sum[:]), "=")
			if tok == "ssh-dss" {
				return true, "DSA (obsoleta)", fp
			}
			if bits := rsaBits(raw); bits > 0 && bits < 2048 {
				return true, "RSA de " + strconv.Itoa(bits) + " bits", fp
			}
			return false, "", ""
		}
	}
	return false, "", ""
}

// rsaBits lee el módulo de una llave pública ssh-rsa (formato wire: string, e, n).
func rsaBits(b []byte) int {
	read := func() []byte {
		if len(b) < 4 {
			return nil
		}
		n := binary.BigEndian.Uint32(b)
		if int(n) > len(b)-4 {
			return nil
		}
		v := b[4 : 4+n]
		b = b[4+n:]
		return v
	}
	if string(read()) != "ssh-rsa" {
		return 0
	}
	_ = read()
	n := read()
	for len(n) > 0 && n[0] == 0 {
		n = n[1:]
	}
	if len(n) == 0 {
		return 0
	}
	bits := len(n) * 8
	for m := n[0]; m&0x80 == 0; m <<= 1 {
		bits--
	}
	return bits
}
