// Package sources descarga y normaliza las fuentes de la base de vulnerabilidades.
// Solo lo usa server-analytic-db (estación con internet); nunca el escáner.
package sources

import (
	"context"
	"io"

	"server-analytic/internal/vulndb"
)

// Fetcher obtiene recursos por URL (inyectable: en pruebas lee fixtures locales).
type Fetcher interface {
	Get(ctx context.Context, url string) (io.ReadCloser, error)
}

// Sink recibe los datos normalizados.
type Sink interface {
	AddRecord(ecosystem, pkg string, r vulndb.Record)
	AddWindows(product string, build int, u vulndb.WinUpdate)
	AddEOL(e vulndb.EOLEntry)
	AddKEV(cve string)
	SetEPSS(cve string, score float64)
	AddMalwareHash(h [32]byte)
	AddYara(rule string)
	DropYara(n int)
	AddSource(s vulndb.Source)
	// Ficha del malware (spec 006).
	AddMalwareHashFamily(h [32]byte, family vulndb.Family)
	AddFamily(f vulndb.Family)
	AddRuleIntel(name string, ri vulndb.RuleIntel)
	SetFamilySource(src string)
}

// Source es una fuente de datos.
type Source interface {
	Name() string
	Fetch(ctx context.Context, f Fetcher, s Sink) error
}
