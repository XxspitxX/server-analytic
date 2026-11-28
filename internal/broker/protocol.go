// Package broker define el protocolo entre la consola de análisis (proceso con red y sin
// privilegios) y el broker (comando oculto del binario del análisis: sin red y, si el operador
// lo acepta, con privilegios). Es JSON por líneas sobre stdin/stdout (spec 008,
// contracts/broker-protocol.md). Este paquete solo tiene tipos y el cliente: lo importan los dos
// binarios y NO DEBE importar red ni el código del análisis (tests/nonet).
package broker

import (
	"encoding/json"
	"fmt"
)

// Protocol es la versión del protocolo.
const Protocol = 1

// MaxLine es el tamaño máximo de una línea de petición.
const MaxLine = 1 << 20

// Códigos de error.
const (
	CodeBadRequest  = "bad_request"
	CodeNotFound    = "not_found"
	CodeForeignHost = "foreign_host"
	CodeForbidden   = "forbidden"
	CodeInvalid     = "invalid"
	CodeTimeout     = "timeout"
	CodeInternal    = "internal"
)

// Operaciones.
const (
	OpHello       = "hello"
	OpReportsList = "reports.list"
	OpReportIndex = "report.index"
	OpFindingGet  = "finding.get"
	OpInspect     = "inspect"
	OpMarkSet     = "mark.set"
	OpMarkUnset   = "mark.unset"
	OpMarksList   = "marks.list"
	OpReportDiff  = "report.diff"
	OpLocalCheck  = "local.check"
	OpAudit       = "audit"
)

// Eventos del registro de la consola (data-model §3).
const (
	EvConsoleStart = "console_start"
	EvConsoleStop  = "console_stop"
	EvMark         = "mark"
	EvUnmark       = "unmark"
	EvOpenFolder   = "open_folder"
	EvOpenTerminal = "open_terminal"
	EvStartSteps   = "start_steps"
	EvInspect      = "inspect"
	EvAIQuery      = "ai_query"
)

// ConsoleEvents son los eventos que la consola puede registrar con OpAudit (los de marcas e
// inspect los registra el propio broker).
var ConsoleEvents = map[string]bool{EvConsoleStart: true, EvConsoleStop: true, EvOpenFolder: true,
	EvOpenTerminal: true, EvStartSteps: true, EvAIQuery: true}

// Request es una petición.
type Request struct {
	ID   int             `json:"id"`
	Op   string          `json:"op"`
	Args json.RawMessage `json:"args,omitempty"`
}

// Response es una respuesta.
type Response struct {
	ID     int             `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
}

// Error es un error del protocolo. Message va en español.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

// Errf crea un *Error.
func Errf(code, format string, a ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// HelloArgs son los argumentos de hello.
type HelloArgs struct {
	Protocol int `json:"protocol"`
}

// Hello es el resultado de hello.
type Hello struct {
	Protocol    int      `json:"protocol"`
	HostID      string   `json:"host_id"`
	Hostname    string   `json:"hostname"`
	Elevated    bool     `json:"elevated"`
	User        string   `json:"user"`
	ToolVersion string   `json:"tool_version"`
	Policies    Policies `json:"policies"`
	OutDir      string   `json:"out_dir"`
	DataDir     string   `json:"data_dir"`
}

// DataDirOr devuelve el data-dir que resolvió el broker, o fallback si no lo informó.
func (h Hello) DataDirOr(fallback string) string {
	if h.DataDir != "" {
		return h.DataDir
	}
	return fallback
}

// Policies son las políticas que conoce el broker.
type Policies struct {
	AI bool `json:"ai"`
}

// Totals cuenta hallazgos por severidad.
type Totals struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// ReportInfo describe un reporte de la lista.
type ReportInfo struct {
	ID            string `json:"id"`
	HostID        string `json:"host_id,omitempty"`
	Hostname      string `json:"hostname,omitempty"`
	OS            string `json:"os,omitempty"`
	CreatedAt     string `json:"created_at,omitempty"`
	SchemaVersion string `json:"schema_version,omitempty"`
	ToolVersion   string `json:"tool_version,omitempty"`
	Totals        Totals `json:"totals"`
	Readable      bool   `json:"readable"`
	Reason        string `json:"reason,omitempty"`
	SameHost      bool   `json:"same_host"`
	Elevated      bool   `json:"elevated"`
}

// ReportsList es el resultado de reports.list.
type ReportsList struct {
	Reports []ReportInfo `json:"reports"`
}

// IDArgs identifica un reporte.
type IDArgs struct {
	ID string `json:"id"`
}

// FindingArgs identifica un hallazgo de un reporte.
type FindingArgs struct {
	ID string `json:"id"`
	FP string `json:"fp"`
}

// IndexRow es una fila del índice compacto (data-model §5).
type IndexRow struct {
	FP    string `json:"fp"`
	Rule  string `json:"rule"`
	Title string `json:"title"`
	Sev   int    `json:"sev"`
	Dom   string `json:"dom"`
	Path  string `json:"path,omitempty"`
	Pkg   string `json:"pkg,omitempty"`
	Proc  string `json:"proc,omitempty"`
	Fix   string `json:"fix,omitempty"`
	Mode  string `json:"mode,omitempty"`
	KEV   bool   `json:"kev,omitempty"`
	Test  bool   `json:"test,omitempty"`
	MConf string `json:"mconf,omitempty"`
	MVerd string `json:"mverd,omitempty"`
	State string `json:"state"`
}

// Estados de un hallazgo en la consola.
const (
	StateOpen          = "open"
	StateFalsePositive = "false_positive"
	StateAccepted      = "accepted"
	StateExpired       = "expired"
)

// FixRow resume una solución del plan.
type FixRow struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Mode        string `json:"mode"`
	Findings    int    `json:"findings"`
	MaxSeverity string `json:"max_severity"`
	// State sale del registro de Apply (fixes/actions.ndjson): pending (sin intentos), o el
	// último resultado registrado para esa solución.
	State string `json:"state"`
}

// ReportIndex es el resultado de report.index.
type ReportIndex struct {
	Report     ReportInfo `json:"report"`
	IndexGzB64 string     `json:"index_gz_b64"`
	Fixes      []FixRow   `json:"fixes"`
}

// MarkArgs son los argumentos de mark.set.
type MarkArgs struct {
	ID     string `json:"id"`
	FP     string `json:"fp"`
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
}

// DiffArgs son los argumentos de report.diff.
type DiffArgs struct {
	Prev string `json:"prev"`
	Curr string `json:"curr"`
}

// LocalCheckArgs son los argumentos de local.check.
type LocalCheckArgs struct {
	ID    string `json:"id"`
	FP    string `json:"fp,omitempty"`
	FixID string `json:"fix_id,omitempty"`
	Path  string `json:"path,omitempty"`
}

// LocalCheck es el resultado de local.check: valores salidos del reporte y validados.
type LocalCheck struct {
	Path    string `json:"path"`
	Exists  bool   `json:"exists"`
	IsDir   bool   `json:"is_dir"`
	Nearest string `json:"nearest,omitempty"`
	Command string `json:"command"`
	FixID   string `json:"fix_id,omitempty"`
	HostID  string `json:"host_id"`
}

// AuditEvent es una línea del registro de la consola (data-model §3).
type AuditEvent struct {
	At          string         `json:"at,omitempty"`
	User        string         `json:"user,omitempty"`
	Session     string         `json:"session,omitempty"`
	Event       string         `json:"event"`
	Report      string         `json:"report,omitempty"`
	Fingerprint string         `json:"fingerprint,omitempty"`
	FixID       string         `json:"fix_id,omitempty"`
	Path        string         `json:"path,omitempty"`
	Detail      map[string]any `json:"detail,omitempty"`
	Result      string         `json:"result"`
	Error       string         `json:"error,omitempty"`
}

// AIDetailKeys son las únicas claves de detail permitidas en ai_query (nunca el contenido).
var AIDetailKeys = map[string]bool{"provider": true, "model": true, "remote": true, "bytes_sent": true}
