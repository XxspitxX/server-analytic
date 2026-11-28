package persistence

import (
	"encoding/xml"
	"path"
	"strings"

	"howett.net/plist"

	"server-analytic/internal/detectors"
)

// windowsTasks lee las tareas programadas como XML (C:\Windows\System32\Tasks).
func windowsTasks(env *detectors.Env) []Item {
	var items []Item
	var walk func(dir string)
	walk = func(dir string) {
		ents, err := env.FS.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range ents {
			p := path.Join(dir, e.Name())
			if e.IsDir() {
				walk(p)
				continue
			}
			b, err := env.FS.ReadFileMax(p, 1<<20)
			if err != nil {
				continue
			}
			var task struct {
				Actions struct {
					Exec []struct {
						Command   string `xml:"Command"`
						Arguments string `xml:"Arguments"`
					} `xml:"Exec"`
				} `xml:"Actions"`
				Principal struct {
					UserID string `xml:"UserId"`
				} `xml:"Principals>Principal"`
			}
			if xml.Unmarshal(utf16ToUTF8(b), &task) != nil {
				continue
			}
			for _, ex := range task.Actions.Exec {
				it := Item{Rule: "SA-PERS-WIN-003", Mechanism: "scheduled-task", Location: p, Target: strings.TrimSpace(ex.Command + " " + ex.Arguments), User: task.Principal.UserID}
				classify(&it, nil, false)
				if strings.HasPrefix(strings.ToLower(it.Target), `c:\users\`) && len(it.Reasons) == 0 {
					it.Reasons = append(it.Reasons, reasonUnowned)
				}
				items = append(items, it)
			}
		}
	}
	walk("/Windows/System32/Tasks")
	return items
}

// utf16ToUTF8 convierte XML UTF-16LE con BOM (formato de las tareas) a UTF-8.
func utf16ToUTF8(b []byte) []byte {
	if len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe {
		out := make([]rune, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			out = append(out, rune(uint16(b[i])|uint16(b[i+1])<<8))
		}
		s := strings.Replace(string(out), `encoding="UTF-16"`, `encoding="UTF-8"`, 1)
		return []byte(s)
	}
	return []byte(strings.Replace(string(b), `encoding="UTF-16"`, `encoding="UTF-8"`, 1))
}

// darwinItems lee LaunchAgents/LaunchDaemons (plist).
func darwinItems(env *detectors.Env) []Item {
	var items []Item
	dirs := []string{"/Library/LaunchAgents", "/Library/LaunchDaemons", "/System/Library/LaunchDaemons"}
	dirs = append(dirs, env.FS.Glob("/Users/*/Library/LaunchAgents")...)
	for _, d := range dirs {
		for _, f := range env.FS.Glob(d + "/*.plist") {
			b, err := env.FS.ReadFileMax(f, 1<<20)
			if err != nil {
				continue
			}
			var pl struct {
				Label            string   `plist:"Label"`
				Program          string   `plist:"Program"`
				ProgramArguments []string `plist:"ProgramArguments"`
				RunAtLoad        bool     `plist:"RunAtLoad"`
			}
			if _, err := plist.Unmarshal(b, &pl); err != nil {
				continue
			}
			target := pl.Program
			if len(pl.ProgramArguments) > 0 {
				target = strings.Join(pl.ProgramArguments, " ")
			}
			it := Item{Rule: "SA-PERS-MAC-001", Mechanism: "launchd", Location: f, Target: target}
			classify(&it, nil, false)
			if strings.HasPrefix(d, "/System/") {
				it.Reasons = nil // del sistema (protegido por SIP)
			}
			items = append(items, it)
		}
	}
	return items
}
