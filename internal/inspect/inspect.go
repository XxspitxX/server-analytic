// Package inspect hace la comprobación en vivo de un hallazgo ("Comprobar ahora", spec 008
// US2; research R7 y R8): lee el estado actual del archivo, su dueño y firma, los procesos que
// lo ejecutan (con su cadena de padres), sus conexiones y la persistencia que lo arranca, y lo
// compara con el reporte. Solo lee: no modifica nada ni usa la red.
package inspect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"server-analytic/internal/broker/index"
	"server-analytic/internal/detectors"
	"server-analytic/internal/redact"
	rs "server-analytic/pkg/reportschema"
)

// FileState es el estado actual del archivo.
type FileState struct {
	Path         string `json:"path"`
	Exists       bool   `json:"exists"`
	Size         int64  `json:"size,omitempty"`
	Mode         string `json:"mode,omitempty"`
	MTime        string `json:"mtime,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	SHA256Report string `json:"sha256_report,omitempty"`
	Changed      bool   `json:"changed"`
}

// Signature es la firma digital del archivo.
type Signature struct {
	Status string `json:"status"` // valid | invalid | unsigned | not_applicable | unknown
	Signer string `json:"signer,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Parent es un proceso de la cadena de padres.
type Parent struct {
	PID  int32  `json:"pid"`
	Name string `json:"name"`
	Exe  string `json:"exe,omitempty"`
	User string `json:"user,omitempty"`
}

// Process es un proceso que ejecuta o usa el archivo.
type Process struct {
	PID       int32    `json:"pid"`
	PPID      int32    `json:"ppid"`
	Name      string   `json:"name"`
	User      string   `json:"user,omitempty"`
	StartedAt string   `json:"started_at,omitempty"`
	CPUPct    float64  `json:"cpu_pct"`
	RSSBytes  uint64   `json:"rss_bytes"`
	Exe       string   `json:"exe,omitempty"`
	Cmdline   string   `json:"cmdline,omitempty"`
	Deleted   bool     `json:"deleted"`
	Via       string   `json:"via"` // exe | arg | open_file
	Parents   []Parent `json:"parents"`
}

// Conn es una conexión o un puerto en escucha de un proceso vinculado.
type Conn struct {
	PID          int32  `json:"pid"`
	Proto        string `json:"proto"`
	Local        string `json:"local"`
	Remote       string `json:"remote,omitempty"`
	State        string `json:"state"`
	PublicRemote bool   `json:"public_remote"`
	Exposed      bool   `json:"exposed"`
}

// Persist es una entrada de persistencia que menciona el archivo.
type Persist struct {
	Mechanism string `json:"mechanism"`
	Location  string `json:"location"`
	Line      string `json:"line,omitempty"`
	Owner     string `json:"owner,omitempty"`
}

// Change es una diferencia con el momento del análisis.
type Change struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// Gap es algo que no se pudo ver (FR-020).
type Gap struct {
	Area   string `json:"area"`
	Reason string `json:"reason"`
}

// Result es el resultado de la comprobación (data-model §6).
type Result struct {
	At          string        `json:"at"`
	Fingerprint string        `json:"fingerprint"`
	File        *FileState    `json:"file"`
	Owner       *rs.FileOwner `json:"owner"`
	Signature   Signature     `json:"signature"`
	Processes   []Process     `json:"processes"`
	Network     []Conn        `json:"network"`
	Persistence []Persist     `json:"persistence"`
	Diff        []Change      `json:"diff"`
	Incomplete  []Gap         `json:"incomplete"`
	Signals     []Signal      `json:"signals"`
	// OwnerKnown indica que se pudo averiguar el dueño (si es false, Owner nil no significa
	// "sin dueño").
	OwnerKnown bool `json:"owner_known"`
	Suggestion  Suggestion    `json:"suggestion"`
}

// PersistItem es una entrada de persistencia del equipo.
type PersistItem struct {
	Mechanism, Location, Target, Owner string
}

// Deps son las fuentes de datos (inyectables en las pruebas).
type Deps struct {
	GOOS        string
	Elevated    bool
	System      detectors.SystemSource
	// Owner devuelve el dueño del archivo; un error indica que no se pudo saber (por ejemplo, el
	// inventario de paquetes todavía se está leyendo).
	Owner       func(ctx context.Context, path string) (*rs.FileOwner, error)
	Persistence func(ctx context.Context) ([]PersistItem, error)
	Signature   func(ctx context.Context, path string) Signature
	OpenFDs     func(pid int32) ([]string, error)
	MaxHash     int64
	Now         func() time.Time
}

// maxParents limita la cadena de padres.
const maxParents = 16

// Check hace la comprobación en vivo de f.
func Check(ctx context.Context, d Deps, f rs.Finding) Result {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.MaxHash == 0 {
		d.MaxHash = 512 << 20
	}
	res := Result{At: d.Now().UTC().Format(time.RFC3339), Fingerprint: f.Fingerprint, Processes: []Process{}, Network: []Conn{},
		Persistence: []Persist{}, Diff: []Change{}, Incomplete: []Gap{}, Signature: Signature{Status: "not_applicable"}}
	path := index.FindingPath(f)
	if path != "" {
		res.File = fileState(path, f, d.MaxHash, &res)
		if d.Owner != nil && res.File.Exists {
			o, err := d.Owner(ctx, path)
			if err != nil {
				res.Incomplete = append(res.Incomplete, Gap{Area: "owner", Reason: err.Error()})
			} else {
				res.OwnerKnown = true
				if o != nil && o.Kind != "" && o.Kind != rs.OwnerNone {
					res.Owner = o
				}
			}
		}
		if d.Signature != nil && res.File.Exists {
			res.Signature = d.Signature(ctx, path)
		}
	}
	pids := res.processes(ctx, d, path)
	res.network(ctx, d, pids)
	res.persistence(ctx, d, path)
	res.diffWithReport(f)
	res.Signals = Signals(f, res)
	res.Suggestion = Suggest(res.Signals)
	if ctx.Err() != nil {
		res.Incomplete = append(res.Incomplete, Gap{Area: "all", Reason: "la comprobación se cortó por tiempo"})
	}
	return res
}

func fileState(path string, f rs.Finding, maxHash int64, res *Result) *FileState {
	fsx := &FileState{Path: path}
	if s, ok := f.Evidence["sha256"].(string); ok {
		fsx.SHA256Report = s
	}
	st, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			res.Incomplete = append(res.Incomplete, Gap{Area: "file", Reason: "no se pudo leer el archivo: " + err.Error()})
			fsx.Exists = true
		}
		return fsx
	}
	fsx.Exists, fsx.Size, fsx.Mode, fsx.MTime = true, st.Size(), st.Mode().String(), st.ModTime().UTC().Format(time.RFC3339)
	if st.Mode().IsRegular() && st.Size() <= maxHash {
		if h, err := hashFile(path); err == nil {
			fsx.SHA256 = h
		} else {
			res.Incomplete = append(res.Incomplete, Gap{Area: "file", Reason: "no se pudo leer el contenido para el hash: " + err.Error()})
		}
	}
	fsx.Changed = fsx.SHA256 != "" && fsx.SHA256Report != "" && fsx.SHA256 != fsx.SHA256Report
	return fsx
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p) // #nosec G304 -- ruta del hallazgo, solo lectura
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// processes busca los procesos que ejecutan o usan path. Devuelve sus PIDs.
func (res *Result) processes(ctx context.Context, d Deps, path string) map[int32]bool {
	pids := map[int32]bool{}
	if d.System == nil || path == "" {
		return pids
	}
	ps, err := d.System.Processes(ctx)
	if err != nil {
		res.Incomplete = append(res.Incomplete, Gap{Area: "processes", Reason: "no se pudo leer la lista de procesos: " + err.Error()})
		return pids
	}
	byPID := map[int32]detectors.Proc{}
	unreadable := 0
	for _, p := range ps {
		byPID[p.PID] = p
		if p.Exe == "" && p.PID > 2 {
			unreadable++
		}
	}
	fdDenied := 0
	for _, p := range ps {
		via := ""
		switch {
		case p.Exe == path:
			via = "exe"
		case argMatch(p.Cmdline, path):
			via = "arg"
		case d.OpenFDs != nil:
			fds, err := d.OpenFDs(p.PID)
			if err != nil {
				fdDenied++
			}
			for _, x := range fds {
				if x == path {
					via = "open_file"
					break
				}
			}
		}
		if via == "" {
			continue
		}
		pids[p.PID] = true
		pr := Process{PID: p.PID, PPID: p.PPID, Name: p.Name, User: p.User, Exe: p.Exe, Cmdline: redact.Mask(p.Cmdline), Deleted: p.Deleted, Via: via, Parents: []Parent{}}
		if dt, ok := d.System.(detectors.ProcDetailer); ok {
			if det, err := dt.Detail(ctx, p.PID); err == nil {
				if !det.StartedAt.IsZero() {
					pr.StartedAt = det.StartedAt.UTC().Format(time.RFC3339)
				}
				pr.CPUPct, pr.RSSBytes = det.CPUPct, det.RSS
			}
		}
		seen := map[int32]bool{p.PID: true}
		for cur := p.PPID; cur > 0 && len(pr.Parents) < maxParents && !seen[cur]; {
			seen[cur] = true
			pp, ok := byPID[cur]
			if !ok {
				break
			}
			pr.Parents = append(pr.Parents, Parent{PID: pp.PID, Name: pp.Name, Exe: pp.Exe, User: pp.User})
			if pp.PID == 1 {
				break
			}
			cur = pp.PPID
		}
		res.Processes = append(res.Processes, pr)
	}
	sort.Slice(res.Processes, func(i, j int) bool { return res.Processes[i].PID < res.Processes[j].PID })
	if !d.Elevated && d.GOOS != "windows" && unreadable > 0 {
		res.Incomplete = append(res.Incomplete, Gap{Area: "processes",
			Reason: fmt.Sprintf("sin privilegios no se ve el ejecutable de %d procesos de otros usuarios: puede haber procesos que usan el archivo y no aparecen", unreadable)})
	}
	if fdDenied > 0 && !d.Elevated {
		res.Incomplete = append(res.Incomplete, Gap{Area: "open_files",
			Reason: fmt.Sprintf("sin privilegios no se ven los archivos abiertos de %d procesos", fdDenied)})
	}
	return pids
}

// argMatch indica si path aparece como argumento exacto de la línea de comando.
func argMatch(cmdline, path string) bool {
	if cmdline == "" || !strings.Contains(cmdline, path) {
		return false
	}
	for _, a := range strings.Fields(cmdline) {
		if strings.Trim(a, `"'`) == path {
			return true
		}
	}
	return false
}

func (res *Result) network(ctx context.Context, d Deps, pids map[int32]bool) {
	if d.System == nil || len(pids) == 0 {
		return
	}
	ss, err := d.System.Sockets(ctx)
	if err != nil {
		res.Incomplete = append(res.Incomplete, Gap{Area: "network", Reason: "no se pudieron leer las conexiones: " + err.Error()})
		return
	}
	for _, s := range ss {
		if !pids[s.PID] {
			continue
		}
		c := Conn{PID: s.PID, Proto: s.Proto, Local: hostPort(s.LocalAddr, s.LocalPort), State: s.State}
		if s.RemoteAddr != "" && s.RemotePort != 0 {
			c.Remote = hostPort(s.RemoteAddr, s.RemotePort)
			c.PublicRemote = !isLocal(s.RemoteAddr)
		}
		c.Exposed = s.State == "LISTEN" && !isLoopback(s.LocalAddr)
		res.Network = append(res.Network, c)
	}
}

func hostPort(a string, p uint32) string {
	if strings.Contains(a, ":") {
		return "[" + a + "]:" + strconv.Itoa(int(p))
	}
	return a + ":" + strconv.Itoa(int(p))
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func isLocal(a string) bool {
	ip, err := netip.ParseAddr(a)
	if err != nil {
		return true
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || cgnat.Contains(ip)
}

func isLoopback(a string) bool {
	ip, err := netip.ParseAddr(a)
	return err == nil && ip.Unmap().IsLoopback()
}

func (res *Result) persistence(ctx context.Context, d Deps, path string) {
	if d.Persistence == nil || path == "" {
		return
	}
	items, err := d.Persistence(ctx)
	if err != nil {
		res.Incomplete = append(res.Incomplete, Gap{Area: "persistence", Reason: err.Error()})
	}
	for _, it := range items {
		if it.Location == path || strings.Contains(it.Target, path) {
			res.Persistence = append(res.Persistence, Persist{Mechanism: it.Mechanism, Location: it.Location, Line: redact.Mask(it.Target), Owner: it.Owner})
		}
	}
}

// diffWithReport compara con lo que vio el análisis (los vínculos de la ficha de malware).
func (res *Result) diffWithReport(f rs.Finding) {
	if res.File != nil {
		if !res.File.Exists {
			res.Diff = append(res.Diff, Change{Kind: "file_missing", Text: "El archivo ya no está en " + res.File.Path + " (borrado o movido)."})
		} else if res.File.Changed {
			res.Diff = append(res.Diff, Change{Kind: "hash_changed", Text: "El contenido del archivo cambió desde el análisis (hash distinto)."})
		}
	}
	if f.MalwareIntel == nil {
		return
	}
	l := f.MalwareIntel.Links
	live := map[int32]bool{}
	for _, p := range res.Processes {
		live[p.PID] = true
	}
	rep := map[int32]bool{}
	for _, p := range l.Processes {
		rep[int32(p.PID)] = true // #nosec G115 -- PID del propio reporte
		if !live[int32(p.PID)] { // #nosec G115
			res.Diff = append(res.Diff, Change{Kind: "process_gone", Text: fmt.Sprintf("El proceso %d ya no existe.", p.PID)})
		}
	}
	for _, p := range res.Processes {
		if !rep[p.PID] {
			res.Diff = append(res.Diff, Change{Kind: "process_new", Text: fmt.Sprintf("Proceso nuevo desde el análisis: %d (%s).", p.PID, p.Name)})
		}
	}
	remotes := map[string]bool{}
	for _, n := range l.Network {
		remotes[n.Remote] = true
	}
	for _, c := range res.Network {
		if c.Remote != "" && !remotes[c.Remote] {
			res.Diff = append(res.Diff, Change{Kind: "conn_new", Text: "Conexión nueva desde el análisis: " + c.Remote + "."})
		}
	}
	repP, liveP := map[string]bool{}, map[string]bool{}
	for _, p := range l.Persistence {
		repP[p.Location] = true
	}
	for _, p := range res.Persistence {
		liveP[p.Location] = true
		if !repP[p.Location] {
			res.Diff = append(res.Diff, Change{Kind: "persist_new", Text: "Persistencia nueva: " + p.Location + "."})
		}
	}
	for loc := range repP {
		if !liveP[loc] {
			res.Diff = append(res.Diff, Change{Kind: "persist_gone", Text: "La persistencia ya no está: " + loc + "."})
		}
	}
}

// tempRe reconoce carpetas temporales.
var tempRe = regexp.MustCompile(`(?i)^(/tmp/|/var/tmp/|/dev/shm/|/private/tmp/|/run/user/\d+/|[a-z]:\\windows\\temp\\|.*\\appdata\\local\\temp\\)`)

// InTemp indica si la ruta está en una carpeta temporal.
func InTemp(p string) bool { return tempRe.MatchString(filepath.ToSlash(p)) || tempRe.MatchString(p) }
