package hardening

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"

	"howett.net/plist"

	"server-analytic/internal/detectors"
	"server-analytic/internal/rules"
)

// fileRegex: pattern debe estar presente (expect: present) o ausente (expect: absent)
// en el contenido de los archivos (path + paths con globs). Ignora comentarios '#'.
func fileRegex(env *detectors.Env, c rules.Check) Result {
	files := []string{}
	for _, p := range append([]string{c.Path}, c.Paths...) {
		if p == "" {
			continue
		}
		if strings.ContainsAny(p, "*?[") {
			files = append(files, env.FS.Glob(p)...)
		} else if env.FS.Exists(p) {
			files = append(files, p)
		}
	}
	target := c.Path
	if target == "" && len(c.Paths) > 0 {
		target = c.Paths[0]
	}
	if len(files) == 0 {
		return missing(c, target)
	}
	re, err := regexp.Compile("(?m)" + c.Pattern)
	if err != nil {
		return Result{Status: Skip, Target: target, Reason: "patrón inválido"}
	}
	var match string
	unreadable := false
	for _, f := range files {
		b, err := env.FS.ReadFileMax(f, 4<<20)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				unreadable = true
			}
			continue
		}
		content := stripComments(b)
		if m := re.FindString(content); m != "" {
			match = f + ": " + strings.TrimSpace(m)
			target = f
			break
		}
	}
	if unreadable && match == "" {
		return Result{Status: Skip, Target: target, Reason: "privilege"}
	}
	switch c.Expect {
	case "absent":
		if match != "" {
			return Result{Status: Fail, Target: target, Expected: "sin coincidencia de: " + c.Pattern, Actual: match}
		}
		return Result{Status: Pass, Target: target}
	default: // present
		if match == "" {
			return Result{Status: Fail, Target: target, Expected: "debe existir: " + c.Pattern, Actual: "(no configurado)"}
		}
		return Result{Status: Pass, Target: target}
	}
}

func stripComments(b []byte) string {
	var sb strings.Builder
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		l := sc.Text()
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		sb.WriteString(l)
		sb.WriteByte('\n')
	}
	return sb.String()
}

// filePerm: el modo no debe exceder max_mode y el dueño debe ser owner (si se indica).
func filePerm(env *detectors.Env, c rules.Check) Result {
	st, err := env.FS.Stat(c.Path)
	if err != nil {
		return missing(c, c.Path)
	}
	mode := uint32(st.Mode().Perm())
	max, _ := strconv.ParseUint(c.MaxMode, 8, 32)
	var problems []string
	if c.MaxMode != "" && mode&^uint32(max) != 0 {
		problems = append(problems, "modo "+fmtMode(mode))
	}
	if c.Owner != "" {
		if o := ownerName(env, st); o != "" && o != c.Owner {
			problems = append(problems, "dueño "+o)
		}
	}
	if len(problems) > 0 {
		exp := "modo <= " + c.MaxMode
		if c.Owner != "" {
			exp += ", dueño " + c.Owner
		}
		return Result{Status: Fail, Target: c.Path, Expected: exp, Actual: strings.Join(problems, ", ")}
	}
	return Result{Status: Pass, Target: c.Path}
}

// sysctl: lee /proc/sys/<clave con puntos→barras>.
func sysctl(env *detectors.Env, c rules.Check) Result {
	p := "/proc/sys/" + strings.ReplaceAll(c.Key, ".", "/")
	b, err := env.FS.ReadFileMax(p, 4096)
	if err != nil {
		return missing(c, c.Key)
	}
	v := strings.Join(strings.Fields(string(b)), " ")
	if compare(v, c) {
		return Result{Status: Pass, Target: c.Key}
	}
	return Result{Status: Fail, Target: c.Key, Expected: expectedText(c), Actual: v}
}

// serviceState (systemd, basado en archivos): enabled si hay enlace en algún *.wants.
func serviceState(env *detectors.Env, c rules.Check) Result {
	if len(c.Values) > 0 && c.Expect == "enabled" {
		// Alternativas: basta con que una esté habilitada (p.ej. ufw | firewalld | nftables).
		for _, alt := range c.Values {
			cc := c
			cc.Values, cc.Service, cc.Missing = nil, alt, ""
			if r := serviceState(env, cc); r.Status == Pass {
				return r
			}
		}
		return Result{Status: Fail, Target: strings.Join(c.Values, " | "), Expected: "alguno habilitado", Actual: "ninguno habilitado"}
	}
	svc := c.Service
	if !strings.Contains(svc, ".") {
		svc += ".service"
	}
	exists := false
	for _, d := range []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
		if env.FS.Exists(path.Join(d, svc)) {
			exists = true
		}
	}
	enabled := len(env.FS.Glob("/etc/systemd/system/*.wants/"+svc)) > 0
	masked := false
	if l, err := env.FS.Readlink("/etc/systemd/system/" + svc); err == nil && l == "/dev/null" {
		masked, enabled = true, false
	}
	actual := "deshabilitado"
	switch {
	case !exists && !enabled:
		actual = "no instalado"
	case masked:
		actual = "enmascarado"
	case enabled:
		actual = "habilitado"
	}
	switch c.Expect {
	case "disabled":
		if enabled {
			return Result{Status: Fail, Target: svc, Expected: "deshabilitado o no instalado", Actual: actual}
		}
	case "enabled":
		if !exists && c.Missing == "skip" {
			return Result{Status: Skip, Target: svc, Reason: "no instalado"}
		}
		if !enabled {
			return Result{Status: Fail, Target: svc, Expected: "habilitado", Actual: actual}
		}
	}
	return Result{Status: Pass, Target: svc}
}

// plistValue: lee una clave de un plist (macOS, basado en archivos).
func plistValue(env *detectors.Env, c rules.Check) Result {
	b, err := env.FS.ReadFileMax(c.Path, 4<<20)
	if err != nil {
		return missing(c, c.Path)
	}
	var m map[string]any
	if _, err := plist.Unmarshal(b, &m); err != nil {
		return Result{Status: Skip, Target: c.Path, Reason: "plist ilegible"}
	}
	v, ok := m[c.Key]
	if !ok {
		return missing(c, c.Path+":"+c.Key)
	}
	actual := toString(v)
	if compare(actual, c) {
		return Result{Status: Pass, Target: c.Path + ":" + c.Key}
	}
	return Result{Status: Fail, Target: c.Path + ":" + c.Key, Expected: expectedText(c), Actual: actual}
}

func toString(v any) string {
	switch x := v.(type) {
	case bool:
		if x {
			return "1"
		}
		return "0"
	case uint64:
		return strconv.FormatUint(x, 10)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case string:
		return x
	}
	return ""
}

// commandOutput: ejecuta un comando de la allowlist y busca el patrón.
func commandOutput(ctx context.Context, env *detectors.Env, c rules.Check) Result {
	if env.Exec == nil || !env.Exec.Available(c.Command) {
		return missing(c, c.Command)
	}
	out, err := env.Exec.Run(ctx, c.Command, c.Args...)
	if err != nil && len(out) == 0 {
		if !env.Admin() {
			return Result{Status: Skip, Target: c.Command, Reason: "privilege"}
		}
		return Result{Status: Skip, Target: c.Command, Reason: err.Error()}
	}
	re, err := regexp.Compile("(?mi)" + c.Pattern)
	if err != nil {
		return Result{Status: Skip, Target: c.Command}
	}
	found := re.Find(out) != nil
	first := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	if (c.Expect == "absent") == found {
		return Result{Status: Fail, Target: c.Command, Expected: c.Expect + ": " + c.Pattern, Actual: first}
	}
	return Result{Status: Pass, Target: c.Command}
}

// packages: paquetes que no deben (o deben) estar instalados.
func packages(ctx context.Context, env *detectors.Env, c rules.Check) Result {
	inv, err := env.Inventory.Get(ctx)
	if err != nil || inv == nil || len(inv.OS) == 0 {
		return Result{Status: Skip, Target: strings.Join(c.Packages, ","), Reason: "sin inventario"}
	}
	installed := map[string]bool{}
	for _, comp := range inv.OS {
		installed[comp.Name] = true
	}
	var found []string
	for _, p := range c.Packages {
		if installed[p] {
			found = append(found, p)
		}
	}
	target := strings.Join(c.Packages, ",")
	if c.Type == "package_absent" && len(found) > 0 {
		return Result{Status: Fail, Target: strings.Join(found, ","), Expected: "no instalado", Actual: "instalado: " + strings.Join(found, ", ")}
	}
	if c.Type == "package_present" && len(found) == 0 {
		return Result{Status: Fail, Target: target, Expected: "instalado (" + target + ")", Actual: "no instalado"}
	}
	return Result{Status: Pass, Target: target}
}

// mountOption: el punto de montaje debe existir con las opciones indicadas.
func mountOption(env *detectors.Env, c rules.Check) Result {
	b, err := env.FS.ReadFileMax("/proc/mounts", 4<<20)
	if err != nil {
		return Result{Status: Skip, Target: c.Mount, Reason: "sin /proc/mounts"}
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 && f[1] == c.Mount {
			opts := map[string]bool{}
			for _, o := range strings.Split(f[3], ",") {
				opts[o] = true
			}
			var miss []string
			for _, o := range c.Options {
				if !opts[o] {
					miss = append(miss, o)
				}
			}
			if len(miss) > 0 {
				return Result{Status: Fail, Target: c.Mount, Expected: strings.Join(c.Options, ","), Actual: "faltan: " + strings.Join(miss, ",") + " (" + f[3] + ")"}
			}
			return Result{Status: Pass, Target: c.Mount}
		}
	}
	return missing(c, c.Mount)
}
