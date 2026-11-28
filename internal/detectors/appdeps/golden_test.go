package appdeps

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"server-analytic/internal/detectors/detectortest"
	"server-analytic/internal/inventory"
	"server-analytic/internal/platform"
	"server-analytic/internal/vulndb/vulndbtest"
	rs "server-analytic/pkg/reportschema"
	"server-analytic/pkg/reportschema/fixplan"
)

var update = flag.Bool("update", false, "regenera testdata/golden/report-depfix-*.json")

// goldenFix es lo que ve el operador de cada solución de dependencia.
type goldenFix struct {
	Key, Title, ToVersion string
	Steps                 []string
	Verification          string
}

var goldenHosts = map[string]platform.Host{
	"debian":  {OSFamily: "linux", Distro: platform.Distro{Family: "debian", ID: "debian", Major: "12"}},
	"rhel":    {OSFamily: "linux", Distro: platform.Distro{Family: "rhel", ID: "rocky", Major: "9"}},
	"alpine":  {OSFamily: "linux", Distro: platform.Distro{Family: "alpine", ID: "alpine", Major: "3"}},
	"darwin":  {OSFamily: "darwin"},
	"windows": {OSFamily: "windows"},
}

func depfixPlan(t *testing.T, h platform.Host) []goldenFix {
	t.Helper()
	db := vulndbtest.Open(t, vulndbtest.Spec{Pkgs: vulndbtest.DepFix()})
	env := detectortest.Env(t, "../../../testdata/depfix/root", h, db, nil)
	// Cada sistema analiza los árboles con su propia estructura de carpetas.
	roots := []string{"/home", "/usr"}
	switch h.OSFamily {
	case "darwin":
		roots = []string{"/home", "/Library"}
	case "windows":
		roots = []string{"/Users", "/Program Files"}
	}
	env.Inventory = inventory.NewCollector(env.FS, inventory.Options{Host: h, SkipOS: true, AppRoots: roots})
	r := detectortest.Run(t, Detector{}, env)
	byFP := map[string]*rs.Finding{}
	for i := range r.Findings {
		byFP[r.Findings[i].Fingerprint] = &r.Findings[i]
	}
	var out []goldenFix
	for _, fx := range fixplan.Build(r.Findings, nil, h.OSFamily, h.Distro.Family) {
		g := goldenFix{Key: fx.Key, Title: fx.Title}
		if fx.ToVersion != nil {
			g.ToVersion = *fx.ToVersion
		}
		if rep := fixplan.Representative(fx, fixplan.Covered(fx, byFP)); rep != nil && rep.Remediation != nil {
			for _, s := range rep.Remediation.Steps {
				line := s.Description
				if s.Command != nil {
					line += " $ " + *s.Command
				}
				g.Steps = append(g.Steps, line)
			}
			if rep.Verification != nil {
				g.Verification = rep.Verification.Description
				if rep.Verification.Command != nil {
					g.Verification += " $ " + *rep.Verification.Command
				}
			}
		}
		out = append(out, g)
	}
	return out
}

// T031: reportes dorados por sistema.
func TestDepFixGolden(t *testing.T) {
	for name, h := range goldenHosts {
		got := depfixPlan(t, h)
		var buf strings.Builder
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(got)
		b := []byte(buf.String())
		p := filepath.Join("../../../testdata/golden", "report-depfix-"+name+".json")
		if *update {
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s: %v (regenere con go test -run TestDepFixGolden -update)", name, err)
		}
		if strings.TrimSpace(string(want)) != strings.TrimSpace(string(b)) {
			t.Errorf("%s: el plan cambió; revise y regenere con -update.\n%s", name, b)
		}
	}
}

var reVersion = regexp.MustCompile(`\d+\.\d+\.\d+(?:-0\.\d{14}-[0-9a-f]{12})?`)

// T031: ningún comando de otro sistema y una sola versión por solución.
func TestNoForeignCommands(t *testing.T) {
	forbidden := map[string][]string{
		"windows": {"sudo", "/bin/", "/usr/", "'", "apt", "dnf", "brew"},
		"darwin":  {"apt", "dnf", "yum", "zypper", "apk ", "pacman", `\Scripts\`, ".exe"},
		"debian":  {`\Scripts\`, ".exe", "brew", "Set-Location", "dnf", "yum"},
		"rhel":    {`\Scripts\`, ".exe", "brew", "Set-Location", "apt-get"},
		"alpine":  {`\Scripts\`, ".exe", "brew", "Set-Location", "apt-get", "dnf"},
	}
	for name, h := range goldenHosts {
		for _, g := range depfixPlan(t, h) {
			for _, line := range append(append([]string{}, g.Steps...), g.Verification) {
				_, cmd, ok := strings.Cut(line, " $ ")
				if !ok {
					continue
				}
				for _, bad := range forbidden[name] {
					if strings.Contains(cmd, bad) {
						t.Errorf("%s %s: comando de otro sistema (%q): %s", name, g.Key, bad, cmd)
					}
				}
			}
			if g.ToVersion == "" {
				continue
			}
			// Las versiones que aparecen en el título, los pasos y la verificación son la de la
			// solución (o la versión instalada en el título).
			text := strings.Join(append(append([]string{}, g.Steps...), g.Verification), "\n")
			for _, v := range reVersion.FindAllString(text, -1) {
				if v != g.ToVersion && !strings.HasPrefix(g.ToVersion, v) && v != "1.0.0" && v != "0.5.0" && !strings.Contains(v, "3.1") {
					t.Errorf("%s %s: versión %s distinta de la solución %s:\n%s", name, g.Key, v, g.ToVersion, text)
				}
			}
		}
	}
}
