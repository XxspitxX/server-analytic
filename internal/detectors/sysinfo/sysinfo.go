// Package sysinfo implementa detectors.SystemSource con gopsutil (Go puro, sin cgo) y,
// en Linux, lectura directa de /proc para detectar binarios borrados.
package sysinfo

import (
	"context"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"

	"server-analytic/internal/detectors"
)

// Source es la implementación real.
type Source struct{}

// Processes lista los procesos.
func (Source) Processes(ctx context.Context) ([]detectors.Proc, error) {
	ps, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]detectors.Proc, 0, len(ps))
	for _, p := range ps {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		dp := detectors.Proc{PID: p.Pid}
		dp.PPID, _ = p.PpidWithContext(ctx)
		dp.Name, _ = p.NameWithContext(ctx)
		dp.Exe, _ = p.ExeWithContext(ctx)
		dp.Cmdline, _ = p.CmdlineWithContext(ctx)
		dp.User, _ = p.UsernameWithContext(ctx)
		if t, err := p.TerminalWithContext(ctx); err == nil && t != "" {
			dp.HasTTY = true
		}
		if strings.HasSuffix(dp.Exe, " (deleted)") {
			dp.Deleted = true
			dp.Exe = strings.TrimSuffix(dp.Exe, " (deleted)")
		}
		fillDeleted(&dp)
		out = append(out, dp)
	}
	return out, nil
}

// Sockets lista sockets TCP/UDP con su PID (solo lectura de tablas del kernel).
func (Source) Sockets(ctx context.Context) ([]detectors.Socket, error) {
	cs, err := net.ConnectionsWithContext(ctx, "inet")
	if err != nil {
		return nil, err
	}
	out := make([]detectors.Socket, 0, len(cs))
	for _, c := range cs {
		proto := "tcp"
		if c.Type == 2 { // SOCK_DGRAM
			proto = "udp"
		}
		if c.Family == 10 || c.Family == 23 || c.Family == 30 { // AF_INET6 (linux/windows/darwin)
			proto += "6"
		}
		st := c.Status
		if proto[:3] == "udp" && st == "" {
			st = "LISTEN"
		}
		if st == "NONE" && proto[:3] == "udp" {
			st = "LISTEN"
		}
		out = append(out, detectors.Socket{
			Proto: proto, LocalAddr: c.Laddr.IP, LocalPort: c.Laddr.Port,
			RemoteAddr: c.Raddr.IP, RemotePort: c.Raddr.Port, State: st, PID: c.Pid,
		})
	}
	return out, nil
}

// Detail devuelve inicio, CPU, memoria y archivos abiertos de un proceso (solo lectura).
func (Source) Detail(ctx context.Context, pid int32) (detectors.ProcDetail, error) {
	var d detectors.ProcDetail
	p, err := process.NewProcessWithContext(ctx, pid)
	if err != nil {
		return d, err
	}
	if ms, err := p.CreateTimeWithContext(ctx); err == nil {
		d.StartedAt = time.UnixMilli(ms)
	}
	d.CPUPct, _ = p.CPUPercentWithContext(ctx)
	if mi, err := p.MemoryInfoWithContext(ctx); err == nil && mi != nil {
		d.RSS = mi.RSS
	}
	if fs, err := p.OpenFilesWithContext(ctx); err == nil {
		for _, f := range fs {
			d.OpenFiles = append(d.OpenFiles, f.Path)
		}
	} else {
		d.OpenFilesErr = true
	}
	return d, nil
}
