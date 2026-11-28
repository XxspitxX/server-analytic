package sources

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"server-analytic/internal/vulndb"
)

// Feeds públicos.
const (
	KEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	EPSSURL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
	EOLBase = "https://endoflife.date/api/"
	ArchURL = "https://security.archlinux.org/all.json"
)

// KEV es el catálogo CISA de vulnerabilidades explotadas.
type KEV struct{}

// Name implementa Source.
func (KEV) Name() string { return "cisa-kev" }

// Fetch implementa Source.
func (KEV) Fetch(ctx context.Context, f Fetcher, s Sink) error {
	b, err := readAll(ctx, f, KEVURL)
	if err != nil {
		return err
	}
	var cat struct {
		Vulnerabilities []struct {
			CVE string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &cat); err != nil {
		return err
	}
	for _, v := range cat.Vulnerabilities {
		s.AddKEV(v.CVE)
	}
	s.AddSource(vulndb.Source{Name: "cisa-kev", URL: KEVURL, FetchedAt: now(), Records: len(cat.Vulnerabilities), SHA256: sha(b), License: "CC0 (dominio público, CISA)"})
	return nil
}

// EPSS son las probabilidades de explotación de FIRST.
type EPSS struct{}

// Name implementa Source.
func (EPSS) Name() string { return "epss" }

// Fetch implementa Source.
func (EPSS) Fetch(ctx context.Context, f Fetcher, s Sink) error {
	b, err := readAll(ctx, f, EPSSURL)
	if err != nil {
		return err
	}
	zr, err := gzip.NewReader(strings.NewReader(string(b)))
	if err != nil {
		return err
	}
	n := 0
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "cve,") {
			continue
		}
		p := strings.Split(line, ",")
		if len(p) >= 2 {
			if v, err := strconv.ParseFloat(p[1], 64); err == nil && v >= 0.001 {
				s.SetEPSS(p[0], v)
				n++
			}
		}
	}
	s.AddSource(vulndb.Source{Name: "epss", URL: EPSSURL, FetchedAt: now(), Records: n, SHA256: sha(b), License: "FIRST EPSS (uso libre con atribución)"})
	return nil
}

// DefaultEOLProducts son los productos consultados en endoflife.date.
var DefaultEOLProducts = []string{"ubuntu", "debian", "rhel", "centos", "rocky-linux", "almalinux", "sles", "opensuse", "alpine",
	"amazon-linux", "oracle-linux", "fedora", "windows-server", "windows", "macos"}

// EOL son las fechas de fin de soporte de endoflife.date.
type EOL struct{ Products []string }

// Name implementa Source.
func (EOL) Name() string { return "endoflife" }

// Fetch implementa Source.
func (e EOL) Fetch(ctx context.Context, f Fetcher, s Sink) error {
	prods := e.Products
	if len(prods) == 0 {
		prods = DefaultEOLProducts
	}
	n := 0
	for _, p := range prods {
		b, err := readAll(ctx, f, EOLBase+p+".json")
		if err != nil {
			return fmt.Errorf("eol %s: %w", p, err)
		}
		var cycles []map[string]any
		if err := json.Unmarshal(b, &cycles); err != nil {
			return fmt.Errorf("eol %s: %w", p, err)
		}
		for _, c := range cycles {
			cycle := fmt.Sprint(c["cycle"])
			date := ""
			switch v := c["eol"].(type) {
			case string:
				date = v
			case bool:
				if v {
					date = "1970-01-01" // EOL sin fecha conocida
				}
			}
			label, _ := c["releaseLabel"].(string)
			s.AddEOL(vulndb.EOLEntry{Product: p, Cycle: strings.ToLower(cycle), EOL: date, Label: label})
			n++
		}
	}
	s.AddSource(vulndb.Source{Name: "endoflife.date", URL: EOLBase, FetchedAt: now(), Records: n, License: "MIT (endoflife.date)"})
	return nil
}

// Arch son los avisos de seguridad de Arch Linux.
type Arch struct{}

// Name implementa Source.
func (Arch) Name() string { return "arch" }

// Fetch implementa Source.
func (Arch) Fetch(ctx context.Context, f Fetcher, s Sink) error {
	b, err := readAll(ctx, f, ArchURL)
	if err != nil {
		return err
	}
	var groups []struct {
		Name       string   `json:"name"`
		Packages   []string `json:"packages"`
		Status     string   `json:"status"`
		Severity   string   `json:"severity"`
		Affected   string   `json:"affected"`
		Fixed      *string  `json:"fixed"`
		Issues     []string `json:"issues"`
		Advisories []string `json:"advisories"`
	}
	if err := json.Unmarshal(b, &groups); err != nil {
		return err
	}
	n := 0
	for _, g := range groups {
		if g.Status == "Not affected" {
			continue
		}
		rec := vulndb.Record{ID: g.Name, Aliases: g.Issues, Severity: dbSeverity(map[string]any{"severity": g.Severity})}
		ev := []vulndb.Event{{Introduced: "0"}}
		if g.Fixed != nil && *g.Fixed != "" {
			ev = append(ev, vulndb.Event{Fixed: *g.Fixed})
			rec.Fixed = []string{*g.Fixed}
		} else {
			ev = append(ev, vulndb.Event{LastAffected: g.Affected})
		}
		rec.Ranges = []vulndb.Range{{Type: "ECOSYSTEM", Events: ev}}
		for _, p := range g.Packages {
			s.AddRecord("Arch Linux", p, rec)
			n++
		}
	}
	s.AddSource(vulndb.Source{Name: "arch-security", URL: ArchURL, FetchedAt: now(), Records: n, SHA256: sha(b), License: "Arch Linux (datos públicos)"})
	return nil
}

func readAll(ctx context.Context, f Fetcher, u string) ([]byte, error) {
	rc, err := f.Get(ctx, u)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, 2<<30))
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }
