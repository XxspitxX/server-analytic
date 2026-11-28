// Package schemas expone los JSON Schema de los contratos (copiados de
// specs/001-server-security-scanner/contracts/) embebidos en el binario.
package schemas

import _ "embed"

// ReportSchema es el JSON Schema del reporte (report.json).
//
//go:embed report.schema.json
var ReportSchema []byte

// LiveEventsSchema es el JSON Schema de cada línea de findings.ndjson.
//
//go:embed live-events.schema.json
var LiveEventsSchema []byte

// ReportSchemaURL y LiveEventsSchemaURL son los $id de los esquemas.
const (
	ReportSchemaURL     = "https://server-analytic.local/schemas/report/1.0.0"
	LiveEventsSchemaURL = "https://server-analytic.local/schemas/live-events/1.0.0"
)
