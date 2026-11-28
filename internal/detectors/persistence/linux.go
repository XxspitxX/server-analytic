package persistence

import (
	"bufio"
	"bytes"
	"path"
	"strings"

	"server-analytic/internal/detectors"
)

func linuxItems(env *detectors.Env, owners map[string]string) []Item {
	fs := env.FS
	exists = func(p string) bool { return fs.Exists(p) }
	var items []Item
	// systemd: unidades de administrador (/etc) y de paquetes sin dueño.
	for _, dir := range []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/system"} {
		for _, unit := range fs.Glob(dir + "/*.service") {
			if st, err := fs.Lstat(unit); err == nil && st.Mode()&0o170000 == 0o120000 {
				continue // enlace (habilitación o alias): se analiza la unidad real
			}
			b, err := fs.ReadFileMax(unit, 1<<20)
			if err != nil {
				continue
			}
			owned := owners[unit] != "" || owners[strings.Replace(unit, "/usr/lib/", "/lib/", 1)] != "" || owners[strings.Replace(unit, "/lib/", "/usr/lib/", 1)] != ""
			for _, exec := range unitExecs(b) {
				it := Item{Rule: "SA-PERS-LNX-001", Mechanism: "systemd", Location: unit, Target: exec, Owner: owners[unit]}
				classify(&it, owners, true)
				if owned {
					it.Reasons = dropReason(it.Reasons, reasonUnpackaged) // unidad de un paquete: solo razones fuertes
				}
				items = append(items, it)
			}
		}
		for _, timer := range fs.Glob(dir + "/*.timer") {
			if owners[timer] == "" && len(owners) > 0 && strings.HasPrefix(timer, "/etc/") {
				items = append(items, Item{Rule: "SA-PERS-LNX-001", Mechanism: "systemd-timer", Location: timer, Target: timer, Reasons: []string{reasonUnowned}})
			}
		}
	}
	// cron.
	cronFiles := []string{"/etc/crontab", "/etc/anacrontab"}
	cronFiles = append(cronFiles, fs.Glob("/etc/cron.d/*")...)
	for _, f := range cronFiles {
		items = append(items, cronItems(fs, f, "", true, owners)...)
	}
	for _, f := range append(fs.Glob("/var/spool/cron/crontabs/*"), fs.Glob("/var/spool/cron/*")...) {
		if st, err := fs.Stat(f); err == nil && !st.IsDir() {
			items = append(items, cronItems(fs, f, path.Base(f), false, owners)...)
		}
	}
	for _, d := range []string{"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"} {
		for _, s := range fs.Glob(d + "/*") {
			b, _ := fs.ReadFileMax(s, 1<<20)
			it := Item{Rule: "SA-PERS-LNX-002", Mechanism: "cron-script", Location: s, Target: firstLines(b, 20), Owner: owners[s]}
			classify(&it, owners, false)
			if it.Owner == "" && len(owners) > 0 && len(it.Reasons) == 0 {
				it.Reasons = append(it.Reasons, reasonUnowned)
			}
			items = append(items, it)
		}
	}
	// ld.so.preload.
	if b, err := fs.ReadFileMax("/etc/ld.so.preload", 1<<20); err == nil {
		if t := strings.TrimSpace(stripComments(string(b))); t != "" {
			items = append(items, Item{Rule: "SA-PERS-LNX-003", Mechanism: "ld.so.preload", Location: "/etc/ld.so.preload", Target: t, Reasons: []string{reasonPreload}})
		}
	}
	// rc.local, perfiles de shell globales.
	for _, f := range append([]string{"/etc/rc.local", "/etc/rc.d/rc.local", "/etc/bash.bashrc", "/etc/profile", "/etc/zshrc"}, fs.Glob("/etc/profile.d/*.sh")...) {
		b, err := fs.ReadFileMax(f, 1<<20)
		if err != nil {
			continue
		}
		body := strings.TrimSpace(stripComments(string(b)))
		if body == "" || body == "exit 0" {
			continue
		}
		it := Item{Rule: "SA-PERS-LNX-005", Mechanism: "init-script", Location: f, Target: firstLines([]byte(body), 30), Owner: owners[f]}
		classify(&it, owners, false)
		if strings.HasSuffix(f, "rc.local") && len(it.Reasons) == 0 && it.Owner == "" {
			it.Reasons = append(it.Reasons, reasonUnowned)
		}
		if strings.HasPrefix(f, "/etc/profile.d/") && it.Owner == "" && len(owners) > 0 && len(it.Reasons) == 0 {
			it.Reasons = append(it.Reasons, reasonUnowned)
		}
		items = append(items, it)
	}
	// Módulos del kernel cargados sin paquete dueño.
	items = append(items, kernelModules(env, owners)...)
	// authorized_keys con command= (puerta trasera persistente).
	for _, f := range append(fs.Glob("/home/*/.ssh/authorized_keys*"), fs.Glob("/root/.ssh/authorized_keys*")...) {
		b, err := fs.ReadFileMax(f, 1<<20)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "command=") || strings.Contains(line, ",command=") {
				user := path.Base(path.Dir(path.Dir(f)))
				it := Item{Rule: "SA-PERS-LNX-006", Mechanism: "ssh-forced-command", Location: f, Target: truncate(line, 300), User: user, Reasons: []string{reasonForcedCmd}}
				classify(&it, owners, false)
				items = append(items, it)
			}
		}
	}
	return items
}

func dropReason(rs []string, r string) []string {
	var out []string
	for _, x := range rs {
		if x != r {
			out = append(out, x)
		}
	}
	return out
}

func unitExecs(b []byte) []string {
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		for _, k := range []string{"ExecStart=", "ExecStartPre=", "ExecStartPost=", "ExecStop="} {
			if v, ok := strings.CutPrefix(line, k); ok {
				v = strings.TrimLeft(v, "-@:+!")
				if v != "" {
					out = append(out, v)
				}
			}
		}
	}
	return out
}

func cronItems(fs interface {
	ReadFileMax(string, int64) ([]byte, error)
}, f, user string, systemFormat bool, owners map[string]string) []Item {
	b, err := fs.ReadFileMax(f, 1<<20)
	if err != nil {
		return nil
	}
	var out []Item
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.Contains(strings.SplitN(line, " ", 2)[0], "=") {
			continue
		}
		fields := strings.Fields(line)
		n := 5
		if strings.HasPrefix(fields[0], "@") {
			n = 1
		}
		u := user
		if systemFormat && len(fields) > n {
			u = fields[n]
			n++
		}
		if len(fields) <= n {
			continue
		}
		cmd := strings.Join(fields[n:], " ")
		it := Item{Rule: "SA-PERS-LNX-002", Mechanism: "cron", Location: f, Target: cmd, User: u, Owner: owners[f]}
		classify(&it, owners, true)
		if !systemFormat && len(it.Reasons) == 0 {
			// Crontab de usuario: no estándar por definición, se informa como bajo.
			it.Reasons = append(it.Reasons, reasonUnowned)
			it.Severity = "low"
		}
		out = append(out, it)
	}
	return out
}

func kernelModules(env *detectors.Env, owners map[string]string) []Item {
	b, err := env.FS.ReadFileMax("/proc/modules", 4<<20)
	if err != nil || len(owners) == 0 || env.Host.Environment == "container" {
		return nil // en contenedores /proc/modules muestra el kernel del host
	}
	kver := env.Host.Kernel
	if kver == "" {
		if k, err := env.FS.ReadFileMax("/proc/sys/kernel/osrelease", 256); err == nil {
			kver = strings.TrimSpace(string(k))
		}
	}
	paths := map[string]string{}
	dep, err := env.FS.ReadFileMax("/lib/modules/"+kver+"/modules.dep", 16<<20)
	if err != nil {
		return nil // sin árbol de módulos del kernel en ejecución no se puede evaluar
	}
	if true {
		for _, line := range strings.Split(string(dep), "\n") {
			p := strings.SplitN(line, ":", 2)[0]
			if p == "" {
				continue
			}
			name := strings.TrimSuffix(path.Base(p), path.Ext(p))
			name = strings.TrimSuffix(strings.TrimSuffix(name, ".ko"), ".ko")
			name = strings.ReplaceAll(name, "-", "_")
			if !strings.HasPrefix(p, "/") {
				p = "/lib/modules/" + kver + "/" + p
			}
			paths[name] = p
		}
	}
	var out []Item
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		name := f[0]
		p, ok := paths[name]
		reasons := []string{}
		if !ok {
			reasons = append(reasons, reasonUnpackaged) // módulo cargado que no está en modules.dep
		} else if owners[p] == "" && owners[strings.Replace(p, "/lib/", "/usr/lib/", 1)] == "" && !strings.Contains(p, "/updates/dkms/") && !strings.Contains(p, "/extra/") {
			reasons = append(reasons, reasonUnpackaged)
		}
		if len(reasons) > 0 {
			out = append(out, Item{Rule: "SA-PERS-LNX-004", Mechanism: "kernel-module", Location: "/proc/modules", Target: name + " " + p, Reasons: reasons, Severity: "high"})
		}
	}
	return out
}

func stripComments(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

func firstLines(b []byte, n int) string {
	lines := strings.Split(string(b), "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}
