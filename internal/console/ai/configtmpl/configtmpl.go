// Package configtmpl guarda la plantilla comentada de console.yaml (contracts/console-config.md).
// No tiene red: lo importan la consola y el comando `console --config-template` del binario del
// análisis.
package configtmpl

import _ "embed"

// Template es la plantilla que imprime `server-analytic console --config-template`.
//
//go:embed template.yaml
var Template []byte
