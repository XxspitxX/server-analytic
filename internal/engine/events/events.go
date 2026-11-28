// Package events define los eventos en vivo del análisis (contracts/live-events.schema.json)
// y un bus fan-out que los entrega al writer NDJSON, al agregador y al renderer de UI.
package events

import (
	"encoding/json"

	rs "server-analytic/pkg/reportschema"
)

// Tipos de evento.
const (
	ScanStarted    = "scan_started"
	DomainStarted  = "domain_started"
	FindingType    = "finding"
	Progress       = "progress"
	Warning        = "warning"
	DomainFinished = "domain_finished"
	ScanFinished   = "scan_finished"
)

// DomainProgress es el estado de un dominio dentro de un evento progress.
type DomainProgress struct {
	Status     string `json:"status"`
	ItemsDone  int    `json:"items_done"`
	ItemsTotal *int   `json:"items_total"`
}

// Event es un evento del análisis. Solo los campos del tipo correspondiente se serializan.
type Event struct {
	V    int
	Seq  int64
	TS   string
	Type string

	// scan_started
	ScanID        string
	HostID        string
	ToolVersion   string
	DomainList    []string
	Privilege     string
	VulnDBVersion *string

	// domain_started / domain_finished / warning
	Domain     string
	ItemsTotal *int
	Status     string
	DurationMS int64
	Reason     *string
	Count      int

	// finding
	Finding     *rs.Finding
	LiveVisible bool

	// progress
	ElapsedMS int64
	Domains   map[string]DomainProgress
	Counts    rs.SeverityCounts
	// v1.1 (specs/003): avance global (-1 = no informado), ETA y área en curso.
	Percent       int
	EtaMS         *int64
	CurrentDomain string

	// warning
	Code    string
	Message string

	// scan_finished
	ExitCode   int
	ReportPath *string
}

// MarshalJSON produce el objeto del contrato según el tipo de evento.
func (e Event) MarshalJSON() ([]byte, error) {
	m := map[string]any{"v": 1, "seq": e.Seq, "ts": e.TS, "type": e.Type}
	switch e.Type {
	case ScanStarted:
		m["scan_id"] = e.ScanID
		m["host_id"] = e.HostID
		m["tool_version"] = e.ToolVersion
		m["domains"] = nonNil(e.DomainList)
		m["privilege"] = e.Privilege
		m["vulndb_version"] = e.VulnDBVersion
	case DomainStarted:
		m["domain"] = e.Domain
		m["items_total"] = e.ItemsTotal
	case FindingType:
		m["finding"] = e.Finding
		m["live_visible"] = e.LiveVisible
	case Progress:
		m["elapsed_ms"] = e.ElapsedMS
		d := e.Domains
		if d == nil {
			d = map[string]DomainProgress{}
		}
		m["domains"] = d
		m["counts"] = e.Counts
		if e.Percent > 0 {
			m["percent"] = e.Percent
		}
		if e.EtaMS != nil {
			m["eta_ms"] = *e.EtaMS
		}
		if e.CurrentDomain != "" {
			m["current_domain"] = e.CurrentDomain
		}
	case Warning:
		m["code"] = e.Code
		m["message"] = e.Message
		if e.Domain != "" {
			m["domain"] = e.Domain
		}
	case DomainFinished:
		m["domain"] = e.Domain
		m["status"] = e.Status
		m["findings_count"] = e.Count
		m["duration_ms"] = e.DurationMS
		m["reason"] = e.Reason
	case ScanFinished:
		m["status"] = e.Status
		m["exit_code"] = e.ExitCode
		m["report_path"] = e.ReportPath
	}
	return json.Marshal(m)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
