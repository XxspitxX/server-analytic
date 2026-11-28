package sources

import (
	"compress/bzip2"
	"compress/gzip"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strings"

	"server-analytic/internal/vulndb"
)

// ALAS: avisos de Amazon Linux leídos de updateinfo.xml(.gz) del repositorio.
type ALAS struct {
	// Repos: ecosistema → URL de mirror.list (se resuelve repomd.xml → updateinfo).
	Repos map[string]string
}

// DefaultALASRepos son los repositorios por defecto.
var DefaultALASRepos = map[string]string{
	"Amazon Linux:2":    "https://amazonlinux-2-repos-us-east-1.s3.dualstack.us-east-1.amazonaws.com/2/core/latest/x86_64/mirror.list",
	"Amazon Linux:2023": "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list",
}

// Name implementa Source.
func (ALAS) Name() string { return "alas" }

// Fetch implementa Source.
func (a ALAS) Fetch(ctx context.Context, f Fetcher, s Sink) error {
	repos := a.Repos
	if repos == nil {
		repos = DefaultALASRepos
	}
	for eco, ml := range repos {
		base, err := readAll(ctx, f, ml)
		if err != nil {
			return fmt.Errorf("alas %s: %w", eco, err)
		}
		baseURL := strings.TrimRight(strings.TrimSpace(strings.SplitN(string(base), "\n", 2)[0]), "/") + "/"
		repomd, err := readAll(ctx, f, baseURL+"repodata/repomd.xml")
		if err != nil {
			return fmt.Errorf("alas %s repomd: %w", eco, err)
		}
		href := regexp.MustCompile(`<data type="updateinfo">[\s\S]*?<location href="([^"]+)"`).FindSubmatch(repomd)
		if href == nil {
			return fmt.Errorf("alas %s: repomd sin updateinfo", eco)
		}
		u := baseURL + string(href[1])
		rc, err := f.Get(ctx, u)
		if err != nil {
			return err
		}
		var r io.Reader = rc
		if strings.HasSuffix(u, ".gz") {
			if r, err = gzip.NewReader(rc); err != nil {
				_ = rc.Close()
				return err
			}
		}
		n, err := ParseUpdateInfo(r, eco, s)
		_ = rc.Close()
		if err != nil {
			return err
		}
		s.AddSource(vulndb.Source{Name: "alas:" + eco, URL: u, FetchedAt: now(), Records: n, License: "Amazon (datos públicos)"})
	}
	return nil
}

// ParseUpdateInfo lee un updateinfo.xml (formato yum/dnf) y agrega registros.
func ParseUpdateInfo(r io.Reader, eco string, s Sink) (int, error) {
	dec := xml.NewDecoder(r)
	n := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "update" {
			continue
		}
		var u struct {
			Type     string `xml:"type,attr"`
			ID       string `xml:"id"`
			Severity string `xml:"severity"`
			Title    string `xml:"title"`
			Refs     []struct {
				ID   string `xml:"id,attr"`
				Type string `xml:"type,attr"`
			} `xml:"references>reference"`
			Pkgs []struct {
				Name    string `xml:"name,attr"`
				Epoch   string `xml:"epoch,attr"`
				Version string `xml:"version,attr"`
				Release string `xml:"release,attr"`
			} `xml:"pkglist>collection>package"`
		}
		if err := dec.DecodeElement(&u, &se); err != nil || u.Type != "security" {
			continue
		}
		var aliases []string
		for _, ref := range u.Refs {
			if ref.Type == "cve" {
				aliases = append(aliases, ref.ID)
			}
		}
		seen := map[string]bool{}
		for _, p := range u.Pkgs {
			if seen[p.Name] {
				continue
			}
			seen[p.Name] = true
			fixed := p.Version + "-" + p.Release
			if p.Epoch != "" && p.Epoch != "0" {
				fixed = p.Epoch + ":" + fixed
			}
			s.AddRecord(eco, p.Name, vulndb.Record{ID: u.ID, Aliases: aliases, Summary: u.Title, Severity: dbSeverity(map[string]any{"severity": u.Severity}),
				Fixed:  []string{fixed},
				Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: fixed}}}}})
			n++
		}
	}
}

// ELSAURL es el OVAL completo de Oracle Linux.
const ELSAURL = "https://linux.oracle.com/security/oval/com.oracle.elsa-all.xml.bz2"

// ELSA: avisos de Oracle Linux desde OVAL.
type ELSA struct{ URL string }

// Name implementa Source.
func (ELSA) Name() string { return "elsa" }

var (
	reOLRelease = regexp.MustCompile(`Oracle Linux (\d+) is installed`)
	reEarlier   = regexp.MustCompile(`^(\S+) is earlier than (\S+)$`)
)

// Fetch implementa Source.
func (e ELSA) Fetch(ctx context.Context, f Fetcher, s Sink) error {
	u := e.URL
	if u == "" {
		u = ELSAURL
	}
	rc, err := f.Get(ctx, u)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	var r io.Reader = rc
	if strings.HasSuffix(u, ".bz2") {
		r = bzip2.NewReader(rc)
	}
	n, err := ParseOVAL(r, s)
	if err != nil {
		return err
	}
	s.AddSource(vulndb.Source{Name: "elsa", URL: u, FetchedAt: now(), Records: n, License: "Oracle (datos públicos)"})
	return nil
}

// ParseOVAL lee definiciones OVAL de Oracle Linux.
func ParseOVAL(r io.Reader, s Sink) (int, error) {
	dec := xml.NewDecoder(r)
	n := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "definition" {
			continue
		}
		var d struct {
			Class    string `xml:"class,attr"`
			Title    string `xml:"metadata>title"`
			Severity string `xml:"metadata>advisory>severity"`
			Refs     []struct {
				Source string `xml:"source,attr"`
				RefID  string `xml:"ref_id,attr"`
			} `xml:"metadata>reference"`
			Inner []byte `xml:",innerxml"`
		}
		if err := dec.DecodeElement(&d, &se); err != nil || d.Class != "patch" {
			continue
		}
		id := strings.TrimSpace(strings.SplitN(d.Title, ":", 2)[0])
		var aliases []string
		for _, ref := range d.Refs {
			if ref.Source == "CVE" {
				aliases = append(aliases, ref.RefID)
			}
		}
		release := ""
		if m := reOLRelease.FindSubmatch(d.Inner); m != nil {
			release = string(m[1])
		}
		if release == "" {
			continue
		}
		seen := map[string]bool{}
		for _, m := range regexp.MustCompile(`comment="([^"]+ is earlier than [^"]+)"`).FindAllSubmatch(d.Inner, -1) {
			mm := reEarlier.FindStringSubmatch(string(m[1]))
			if mm == nil || seen[mm[1]] {
				continue
			}
			seen[mm[1]] = true
			s.AddRecord("Oracle Linux:"+release, mm[1], vulndb.Record{ID: id, Aliases: aliases, Summary: d.Title, Severity: dbSeverity(map[string]any{"severity": d.Severity}),
				Fixed:  []string{mm[2]},
				Ranges: []vulndb.Range{{Type: "ECOSYSTEM", Events: []vulndb.Event{{Introduced: "0"}, {Fixed: mm[2]}}}}})
			n++
		}
	}
}
