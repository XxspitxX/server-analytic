// Package i18n contiene el catálogo de mensajes de cara al usuario (español).
// Las claves son estables para poder agregar otros idiomas.
package i18n

import (
	_ "embed"
	"fmt"
	"sync"

	"go.yaml.in/yaml/v3"
)

//go:embed es.yaml
var esYAML []byte

var (
	once    sync.Once
	catalog map[string]string
)

func load() {
	catalog = map[string]string{}
	if err := yaml.Unmarshal(esYAML, &catalog); err != nil {
		panic("i18n: es.yaml inválido: " + err.Error())
	}
}

// T devuelve el mensaje de la clave formateado con args (fmt.Sprintf). Si la clave no
// existe devuelve "!clave!" para que sea evidente en pruebas.
func T(key string, args ...any) string {
	once.Do(load)
	msg, ok := catalog[key]
	if !ok {
		return "!" + key + "!"
	}
	if len(args) == 0 {
		return msg
	}
	return fmt.Sprintf(msg, args...)
}

// Has indica si la clave existe.
func Has(key string) bool {
	once.Do(load)
	_, ok := catalog[key]
	return ok
}

// SeverityLabel devuelve la etiqueta en español de una severidad.
func SeverityLabel(sev string) string { return T("severity." + sev) }

// StatusLabel devuelve la etiqueta en español de un estado de reconciliación incremental
// (spec 009). Un estado vacío (análisis normal) devuelve "".
func StatusLabel(status string) string {
	if status == "" {
		return ""
	}
	return T("status." + status)
}

// DomainLabel devuelve la etiqueta corta en español de un dominio.
func DomainLabel(domain string) string { return T("domain." + domain) }
