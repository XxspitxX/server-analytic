package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"server-analytic/internal/vulndb"
)

// MSRCUpdatesURL lista los documentos CVRF mensuales.
const MSRCUpdatesURL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"

// MSRC: actualizaciones acumulativas de Windows (KB, build corregido, CVE).
type MSRC struct{ Months int }

// Name implementa Source.
func (MSRC) Name() string { return "msrc" }

var reWinBuild = regexp.MustCompile(`^10\.0\.(\d+)\.(\d+)$`)

// ProductKey mapea el nombre de producto MSRC + build a la clave del bucket "win".
func ProductKey(name string, build int) string {
	l := strings.ToLower(name)
	switch {
	case strings.Contains(l, "windows server 2016"):
		return "windows-server-2016"
	case strings.Contains(l, "windows server 2019"):
		return "windows-server-2019"
	case strings.Contains(l, "windows server 2022"):
		return "windows-server-2022"
	case strings.Contains(l, "windows server 2025"):
		return "windows-server-2025"
	case strings.Contains(l, "windows server 2012 r2"):
		return "windows-server-2012-r2"
	case strings.Contains(l, "windows 11"):
		return "windows-11"
	case strings.Contains(l, "windows 10"):
		return "windows-10"
	}
	return ""
}

// Fetch implementa Source.
func (m MSRC) Fetch(ctx context.Context, f Fetcher, s Sink) error {
	b, err := readAll(ctx, f, MSRCUpdatesURL)
	if err != nil {
		return err
	}
	var list struct {
		Value []struct {
			ID      string `json:"ID"`
			CvrfURL string `json:"CvrfUrl"`
		} `json:"value"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	months := m.Months
	if months == 0 {
		months = 12
	}
	sort.Slice(list.Value, func(i, j int) bool { return list.Value[i].ID > list.Value[j].ID })
	if len(list.Value) > months {
		list.Value = list.Value[:months]
	}
	n := 0
	for _, doc := range list.Value {
		db, err := readAll(ctx, f, doc.CvrfURL)
		if err != nil {
			return fmt.Errorf("msrc %s: %w", doc.ID, err)
		}
		c, err := ParseCVRF(db, s)
		if err != nil {
			return fmt.Errorf("msrc %s: %w", doc.ID, err)
		}
		n += c
	}
	s.AddSource(vulndb.Source{Name: "msrc", URL: MSRCUpdatesURL, FetchedAt: now(), Records: n, License: "Microsoft (datos públicos)"})
	return nil
}

// ParseCVRF lee un documento CVRF JSON de MSRC.
func ParseCVRF(b []byte, s Sink) (int, error) {
	var doc struct {
		ProductTree struct {
			FullProductName []struct {
				ProductID string `json:"ProductID"`
				Value     string `json:"Value"`
			} `json:"FullProductName"`
		} `json:"ProductTree"`
		Vulnerability []struct {
			CVE           string `json:"CVE"`
			CVSSScoreSets []struct {
				BaseScore float64  `json:"BaseScore"`
				ProductID []string `json:"ProductID"`
			} `json:"CVSSScoreSets"`
			Remediations []struct {
				Description struct {
					Value string `json:"Value"`
				} `json:"Description"`
				ProductID  []string `json:"ProductID"`
				FixedBuild string   `json:"FixedBuild"`
				Type       int      `json:"Type"`
			} `json:"Remediations"`
		} `json:"Vulnerability"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return 0, err
	}
	names := map[string]string{}
	for _, p := range doc.ProductTree.FullProductName {
		names[p.ProductID] = p.Value
	}
	type key struct {
		product string
		build   int
		kb      string
	}
	agg := map[key]*vulndb.WinUpdate{}
	for _, v := range doc.Vulnerability {
		score := 0.0
		for _, c := range v.CVSSScoreSets {
			if c.BaseScore > score {
				score = c.BaseScore
			}
		}
		for _, r := range v.Remediations {
			m := reWinBuild.FindStringSubmatch(r.FixedBuild)
			if m == nil {
				continue
			}
			build, _ := strconv.Atoi(m[1])
			ubr, _ := strconv.Atoi(m[2])
			kb := strings.TrimSpace(r.Description.Value)
			if kb != "" && !strings.HasPrefix(kb, "KB") {
				kb = "KB" + kb
			}
			for _, pid := range r.ProductID {
				prod := ProductKey(names[pid], build)
				if prod == "" {
					continue
				}
				k := key{prod, build, kb}
				u, ok := agg[k]
				if !ok {
					u = &vulndb.WinUpdate{KB: kb, FixedUBR: ubr}
					agg[k] = u
				}
				if !containsStr(u.CVEs, v.CVE) {
					u.CVEs = append(u.CVEs, v.CVE)
				}
				if score > u.MaxCVSS {
					u.MaxCVSS = score
				}
			}
		}
	}
	for k, u := range agg {
		s.AddWindows(k.product, k.build, *u)
	}
	return len(agg), nil
}

func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
