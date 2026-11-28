package live

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"server-analytic/internal/engine/events"
	"server-analytic/internal/schemacheck"
	rs "server-analytic/pkg/reportschema"
)

func f(sev, domain, title string) *rs.Finding {
	return &rs.Finding{Severity: sev, Domain: domain, Title: title}
}

func TestPlainVisibility(t *testing.T) {
	var buf bytes.Buffer
	p := NewPlain(&buf, false)
	bus := events.NewBus()
	bus.SubscribeSync(p.Handle)
	bus.RegisterDomains([]string{rs.DomainNetworkPorts})
	bus.Publish(events.Event{Type: events.FindingType, Finding: f(rs.SeverityLow, rs.DomainNetworkPorts, "bajo"), LiveVisible: false})
	bus.Publish(events.Event{Type: events.FindingType, Finding: f(rs.SeverityHigh, rs.DomainNetworkPorts, "Servicio expuesto: redis"), LiveVisible: true})
	bus.Publish(events.Event{Type: events.Progress})
	out := buf.String()
	if strings.Contains(out, "bajo") {
		t.Fatal("hallazgo bajo no debe listarse")
	}
	if !strings.Contains(out, "[ALTA]    puertos      Servicio expuesto: redis") {
		t.Fatalf("formato de línea: %q", out)
	}
	if !strings.Contains(out, "progreso: 0% · 0/1 áreas · 2 hallazgos · 00:00:00") {
		t.Fatalf("progreso (contador incluye el bajo): %q", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Fatal("sin TTY no debe haber ANSI")
	}
}

func TestProgressThrottle(t *testing.T) {
	var buf bytes.Buffer
	p := NewPlain(&buf, false)
	p.ProgressEvery = time.Hour
	for i := 0; i < 5; i++ {
		p.Handle(events.Event{Type: events.Progress})
	}
	if strings.Count(buf.String(), "progreso:") != 1 {
		t.Fatalf("debe limitarse la frecuencia: %q", buf.String())
	}
}

func TestNDJSONStdout(t *testing.T) {
	var buf bytes.Buffer
	n := NewNDJSON(&buf)
	bus := events.NewBus()
	bus.SubscribeSync(n.Handle)
	bus.Publish(events.Event{Type: events.Progress})
	bus.Publish(events.Event{Type: events.Warning, Code: "c", Message: "m"})
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if err := schemacheck.ValidateEvent([]byte(l)); err != nil {
			t.Fatalf("%s: %v", l, err)
		}
	}
}

func TestClock(t *testing.T) {
	if Clock(3725*time.Second) != "01:02:05" {
		t.Fatal(Clock(3725 * time.Second))
	}
}

func TestPlainProgressPercentAndETA(t *testing.T) {
	eta := int64(80000)
	e := events.Event{Type: events.Progress, ElapsedMS: 134000, Percent: 63, EtaMS: &eta,
		Domains: map[string]events.DomainProgress{rs.DomainAccounts: {Status: rs.DomainDone}, rs.DomainMalware: {Status: rs.DomainRunning}}}
	line := ProgressLine(e)
	for _, want := range []string{"progreso: 63%", "1/2 áreas", "00:02:14", "~1m20s restantes"} {
		if !strings.Contains(line, want) {
			t.Fatalf("falta %q en %q", want, line)
		}
	}
	if strings.ContainsAny(line, "█░") {
		t.Fatalf("el modo texto no debe dibujar barras: %q", line)
	}
	e.EtaMS = nil
	if strings.Contains(ProgressLine(e), "restantes") {
		t.Fatal("sin ETA no debe mostrar restantes")
	}
}
