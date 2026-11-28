package vulndb

import (
	"encoding/json"
	"sort"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

// IsKEV indica si alguno de los ids está en el catálogo CISA KEV.
func (d *DB) IsKEV(ids ...string) bool {
	for _, id := range ids {
		if d.kev[id] {
			return true
		}
	}
	return false
}

// EPSS devuelve la mayor probabilidad EPSS entre los ids (nil si no hay dato).
func (d *DB) EPSS(ids ...string) *float64 {
	var best *float64
	for _, id := range ids {
		if v, ok := d.epss[id]; ok {
			if best == nil || v > *best {
				vv := v
				best = &vv
			}
		}
	}
	return best
}

// EOLStatus es el resultado de consultar fin de soporte.
type EOLStatus struct {
	Known  bool
	IsEOL  bool
	Date   string
	Source string
}

// EOL consulta la fecha de fin de soporte de product/cycle. Prueba el ciclo exacto y
// luego prefijos ("7.9" → "7").
func (d *DB) EOL(product, cycle string) EOLStatus {
	if d == nil {
		return EOLStatus{}
	}
	cands := []string{cycle}
	if i := strings.Index(cycle, "."); i > 0 {
		cands = append(cands, cycle[:i])
	}
	for _, c := range cands {
		for _, e := range d.eol {
			if e.Product == product && e.Cycle == c {
				st := EOLStatus{Known: true, Date: e.EOL, Source: "endoflife.date"}
				if e.EOL != "" {
					if t, err := time.Parse("2006-01-02", e.EOL); err == nil && d.now().After(t) {
						st.IsEOL = true
					}
				}
				return st
			}
		}
	}
	return EOLStatus{}
}

// WindowsMissing devuelve las actualizaciones acumulativas que corrigen CVE en el build
// del producto y cuyo UBR corregido es mayor que el UBR instalado.
func (d *DB) WindowsMissing(product string, build, ubr int) ([]WinUpdate, error) {
	if d == nil || d.bolt == nil {
		return nil, ErrNoDB
	}
	var ups []WinUpdate
	err := d.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(BucketWin)
		if b == nil {
			return nil
		}
		v := b.Get(WinKey(product, build))
		if v == nil {
			return nil
		}
		return json.Unmarshal(v, &ups)
	})
	if err != nil {
		return nil, err
	}
	var out []WinUpdate
	for _, u := range ups {
		if u.FixedUBR > ubr {
			out = append(out, u)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FixedUBR < out[j].FixedUBR })
	return out, nil
}

// EOLProductForDistro mapea el ID de os-release al producto de endoflife.date.
func EOLProductForDistro(id string) string {
	switch id {
	case "rhel":
		return "rhel"
	case "ol":
		return "oracle-linux"
	case "amzn":
		return "amazon-linux"
	case "sles":
		return "sles"
	case "opensuse-leap":
		return "opensuse"
	case "almalinux":
		return "almalinux"
	case "rocky":
		return "rocky-linux"
	}
	return id
}
