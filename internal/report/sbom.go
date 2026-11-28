package report

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"server-analytic/internal/inventory"
	rs "server-analytic/pkg/reportschema"
)

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxComponent struct {
	Type       string        `json:"type"`
	BOMRef     string        `json:"bom-ref,omitempty"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxBOM struct {
	BOMFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	SerialNumber string `json:"serialNumber"`
	Version      int    `json:"version"`
	Metadata     struct {
		Timestamp string `json:"timestamp"`
		Tools     struct {
			Components []cdxComponent `json:"components"`
		} `json:"tools"`
		Component cdxComponent `json:"component"`
	} `json:"metadata"`
	Components []cdxComponent `json:"components"`
}

// SBOM genera el inventario de software en CycloneDX 1.6 (JSON).
func SBOM(host rs.Host, toolVersion string, inv *inventory.Result) ([]byte, error) {
	var b cdxBOM
	b.BOMFormat, b.SpecVersion, b.Version = "CycloneDX", "1.6", 1
	var u [16]byte
	_, _ = rand.Read(u[:])
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	h := hex.EncodeToString(u[:])
	b.SerialNumber = fmt.Sprintf("urn:uuid:%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:])
	b.Metadata.Timestamp = time.Now().UTC().Format(time.RFC3339)
	b.Metadata.Tools.Components = []cdxComponent{{Type: "application", Name: "server-analytic", Version: toolVersion}}
	b.Metadata.Component = cdxComponent{Type: "operating-system", Name: host.OSName, Version: host.OSVersion,
		Properties: []cdxProperty{{Name: "server-analytic:host_id", Value: host.HostID}, {Name: "server-analytic:hostname", Value: host.Hostname}}}
	b.Components = []cdxComponent{}
	if inv != nil {
		for _, group := range [][]inventory.Component{inv.OS, inv.App} {
			for _, c := range group {
				cc := cdxComponent{Type: "library", Name: c.Name, Version: c.Version, PURL: c.PURL,
					BOMRef: c.Ecosystem + ":" + c.Name + "@" + c.Version}
				cc.Properties = append(cc.Properties, cdxProperty{Name: "server-analytic:ecosystem", Value: c.Ecosystem},
					cdxProperty{Name: "server-analytic:source", Value: c.Source})
				for _, l := range c.Locations {
					cc.Properties = append(cc.Properties, cdxProperty{Name: "server-analytic:location", Value: l})
				}
				b.Components = append(b.Components, cc)
			}
		}
	}
	return json.MarshalIndent(b, "", "  ")
}
