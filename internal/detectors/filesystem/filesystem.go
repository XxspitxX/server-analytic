// Package filesystem detecta permisos peligrosos (SUID/SGID inusuales, archivos
// modificables por cualquiera en rutas sensibles) y secretos expuestos en texto plano
// (FR-015). Los secretos se redactan: nunca se guarda su valor (FR-025).
package filesystem

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"server-analytic/internal/detectors"
	"server-analytic/internal/findings"
	"server-analytic/internal/remediation"
	rs "server-analytic/pkg/reportschema"
)

// Reglas.
const (
	RuleSUID       = "SA-FS-SUID-001"
	RuleWorldWrite = "SA-FS-WW-001"
	RulePrivKey    = "SA-FS-SEC-001"
	RuleToken      = "SA-FS-SEC-002" // #nosec G101 -- id de regla, no un token
	RulePassword   = "SA-FS-SEC-003" // #nosec G101 -- id de regla, no una contraseña
)

var stdBinDirs = []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/lib/", "/lib64/", "/usr/local/bin/", "/usr/local/sbin/", "/snap/"}

// SUID esperables cuando no hay datos de paquetes (base mínima).
var knownSUID = map[string]bool{"passwd": true, "sudo": true, "su": true, "mount": true, "umount": true, "ping": true, "chsh": true, "chfn": true,
	"newgrp": true, "gpasswd": true, "pkexec": true, "crontab": true, "at": true, "fusermount": true, "fusermount3": true, "ssh-keysign": true,
	"unix_chkpwd": true, "dbus-daemon-launch-helper": true, "polkit-agent-helper-1": true, "chage": true, "expiry": true, "wall": true, "write": true,
	"ntfs-3g": true, "Xorg.wrap": true, "staprun": true, "snap-confine": true, "mount.nfs": true, "pam_timestamp_check": true, "sudoedit": true}

// cacheDirs son directorios voluminosos de cachés y SDK que no aportan al análisis.
var cacheDirs = map[string]bool{"node_modules": true, ".git": true, ".cache": true, ".npm": true, ".cargo": true, ".rustup": true,
	".m2": true, ".gradle": true, ".pub-cache": true, ".nuget": true, "__pycache__": true, ".venv": true, ".tox": true,
	".local": false, "snap": false}

var sensitiveWW = []string{"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/var/spool/cron", "/root", "/opt"}

// Detector de archivos.
type Detector struct{}

// Domain implementa detectors.Detector.
func (Detector) Domain() string { return rs.DomainFilesystem }

// Applicable implementa detectors.Detector.
func (Detector) Applicable(*detectors.Env) (bool, string) { return true, "" }

// Run implementa detectors.Detector.
func (Detector) Run(ctx context.Context, env *detectors.Env, emit detectors.Emitter) error {
	inv, _ := env.Inventory.Get(ctx)
	owners := map[string]string{}
	if inv != nil {
		owners = inv.FileOwner
	}
	skips := skipMounts(env)
	count := 0
	tick := func() {
		count++
		if count%1000 == 0 {
			emit.Progress(count, nil)
		}
	}
	unix := env.Host.OSFamily != "windows"
	if unix {
		roots := []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/etc", "/var", "/srv", "/home", "/root", "/tmp", "/dev/shm", "/boot"}
		seen := map[string]bool{}
		for _, root := range roots {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !env.FS.Exists(root) {
				continue
			}
			_ = env.FS.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
				if ctx.Err() != nil {
					return fs.SkipAll
				}
				if err != nil {
					return nil
				}
				if env.Excluded(p) {
					if d.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
				if d.IsDir() {
					if skipDir(p, d.Name(), skips) {
						return fs.SkipDir
					}
				}
				if d.Type()&fs.ModeSymlink != 0 || seen[p] {
					return nil
				}
				seen[p] = true
				tick()
				info, err := d.Info()
				if err != nil {
					return nil
				}
				mode := info.Mode()
				if mode.IsRegular() && mode&(fs.ModeSetuid|fs.ModeSetgid) != 0 {
					if f, ok := checkSUID(env, p, mode, owners); ok {
						emit.Finding(f)
					}
				}
				if mode.Perm()&0o002 != 0 && inSensitive(p) {
					if mode.IsDir() && mode&fs.ModeSticky != 0 {
						return nil // directorio compartido con sticky bit
					}
					emit.Finding(worldWritable(env, p, mode))
				}
				return nil
			})
		}
	}
	for _, f := range scanSecrets(ctx, env, skips, tick) {
		emit.Finding(f)
	}
	emit.Progress(count, &count)
	return nil
}

func skipDir(p, name string, skips []string) bool {
	if name == "proc" && p == "/proc" || cacheDirs[name] {
		return true
	}
	for _, s := range skips {
		if p == s || strings.HasPrefix(p, s+"/") {
			return true
		}
	}
	return p == "/var/lib/docker" || p == "/var/lib/containerd" || p == "/var/cache" || p == "/var/lib/snapd/snaps"
}

func inSensitive(p string) bool {
	for _, s := range sensitiveWW {
		if p == s || strings.HasPrefix(p, s+"/") {
			return !strings.HasPrefix(p, "/var/tmp") && !strings.HasPrefix(p, "/usr/tmp")
		}
	}
	return false
}

func checkSUID(env *detectors.Env, p string, mode fs.FileMode, owners map[string]string) (rs.Finding, bool) {
	inStd := false
	for _, d := range stdBinDirs {
		if strings.HasPrefix(p, d) {
			inStd = true
		}
	}
	reason := ""
	switch {
	case len(owners) > 0 && owners[p] == "":
		reason = "sin paquete dueño"
	case len(owners) == 0 && !inStd:
		reason = "fuera de directorios estándar"
	case len(owners) == 0 && inStd && !knownSUID[path.Base(p)]:
		reason = "no está en la lista de SUID conocidos"
	default:
		return rs.Finding{}, false
	}
	sev := rs.SeverityHigh
	if strings.HasPrefix(p, "/tmp/") || strings.HasPrefix(p, "/dev/shm/") || strings.HasPrefix(p, "/home/") || strings.HasPrefix(p, "/var/tmp/") {
		sev = rs.SeverityCritical
	} else if len(owners) == 0 && inStd {
		sev = rs.SeverityMedium
	}
	kind := "SUID"
	if mode&fs.ModeSetuid == 0 {
		kind = "SGID"
	}
	return env.Build(findings.Spec{
		RuleID: RuleSUID, Domain: rs.DomainFilesystem, Category: "Permisos peligrosos",
		Title:       fmt.Sprintf("Binario %s inusual: %s (%s)", kind, p, reason),
		Severity:    sev,
		EvidenceKey: p,
		Evidence:    map[string]any{"path": p, "mode": fmt.Sprintf("%04o", uint32(mode.Perm())|suidBits(mode)), "issue": "suid_unusual", "detail": reason},
		Exposure:    rs.ExposureNone,
		References:  []rs.Reference{{Type: "mitre", ID: "T1548.001"}},
	}, remediation.Vars{"Path": p, "Kind": kind}), true
}

func suidBits(m fs.FileMode) uint32 {
	var b uint32
	if m&fs.ModeSetuid != 0 {
		b |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		b |= 0o2000
	}
	return b
}

func worldWritable(env *detectors.Env, p string, mode fs.FileMode) rs.Finding {
	kind := "Archivo"
	if mode.IsDir() {
		kind = "Directorio"
	}
	return env.Build(findings.Spec{
		RuleID: RuleWorldWrite, Domain: rs.DomainFilesystem, Category: "Permisos peligrosos",
		Title:       fmt.Sprintf("%s modificable por cualquier usuario en ruta sensible: %s", kind, p),
		Severity:    rs.SeverityHigh,
		EvidenceKey: p,
		Evidence:    map[string]any{"path": p, "mode": fmt.Sprintf("%04o", uint32(mode.Perm())), "issue": "world_writable"},
		Exposure:    rs.ExposureNone,
	}, remediation.Vars{"Path": p})
}

// skipMounts lee /proc/self/mountinfo y devuelve pseudo-FS y montajes de red a omitir.
func skipMounts(env *detectors.Env) []string {
	out := []string{"/proc", "/sys", "/dev/pts", "/run/user"}
	b, err := env.FS.ReadFileMax("/proc/self/mountinfo", 4<<20)
	if err != nil {
		return out
	}
	skip := map[string]bool{"proc": true, "sysfs": true, "devtmpfs": true, "cgroup": true, "cgroup2": true, "nfs": true, "nfs4": true,
		"cifs": true, "smbfs": true, "smb3": true, "fuse.sshfs": true, "overlay": false, "debugfs": true, "tracefs": true, "securityfs": true}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), " - ", 2)
		if len(parts) != 2 {
			continue
		}
		l, r := strings.Fields(parts[0]), strings.Fields(parts[1])
		if len(l) >= 5 && len(r) >= 1 && skip[r[0]] {
			out = append(out, l[4])
		}
	}
	return out
}
