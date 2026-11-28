// Package console es la consola de análisis local (spec 008): servidor HTTP solo en loopback,
// página embebida e IA opcional. Es el único paquete con red y solo lo importa
// cmd/server-analytic-console; leer reportes, comprobar en vivo y guardar marcas lo hace el
// broker (internal/broker/serve) dentro del binario del análisis, sin red. Constitución I,
// "Consola de análisis local" e "IA opcional".
package console
