package report

import (
	"server-analytic/internal/engine/events"
	rs "server-analytic/pkg/reportschema"
)

func eventFinding(f *rs.Finding) events.Event {
	return events.Event{Type: events.FindingType, Finding: f}
}
