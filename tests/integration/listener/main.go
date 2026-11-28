// Programa de prueba: escucha en 0.0.0.0:4444 (simula un binario sospechoso en /tmp).
// Solo se usa en las pruebas de integración dentro de contenedores.
package main

import (
	"net"
	"time"
)

func main() {
	l, err := net.Listen("tcp", "0.0.0.0:4444")
	if err != nil {
		panic(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err == nil {
				_ = c.Close()
			}
		}
	}()
	time.Sleep(24 * time.Hour)
}
