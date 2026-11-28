// Package schemacheck valida documentos JSON contra los esquemas embebidos en schemas/.
package schemacheck

import (
	"bytes"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"server-analytic/schemas"
)

var (
	once      sync.Once
	reportSch *jsonschema.Schema
	eventSch  *jsonschema.Schema
	initErr   error
)

func load() {
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	for url, raw := range map[string][]byte{
		schemas.ReportSchemaURL:     schemas.ReportSchema,
		schemas.LiveEventsSchemaURL: schemas.LiveEventsSchema,
	} {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			initErr = fmt.Errorf("esquema %s inválido: %w", url, err)
			return
		}
		if err := c.AddResource(url, doc); err != nil {
			initErr = err
			return
		}
	}
	if reportSch, initErr = c.Compile(schemas.ReportSchemaURL); initErr != nil {
		return
	}
	eventSch, initErr = c.Compile(schemas.LiveEventsSchemaURL)
}

func validate(s **jsonschema.Schema, data []byte) error {
	once.Do(load)
	if initErr != nil {
		return initErr
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("JSON inválido: %w", err)
	}
	return (*s).Validate(inst)
}

// ValidateReport valida un report.json.
func ValidateReport(data []byte) error { return validate(&reportSch, data) }

// ValidateEvent valida una línea de findings.ndjson.
func ValidateEvent(data []byte) error { return validate(&eventSch, data) }
