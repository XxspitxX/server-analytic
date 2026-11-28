// Package desktop es el ÚNICO paquete que toca la configuración del escritorio del usuario
// (constitución v2.1.1, Principio III, "Integraciones de escritorio"): registra y quita el
// enlace propio del botón "Resolver" del reporte HTML y, al recibirlo, abre una terminal con
// la vista de esa solución.
//
// Forma exacta del enlace (Principio I): server-analytic://fix/<FIX-ID>?host=<host_id>.
// Recibir el enlace nunca aplica nada: solo abre la vista (fix <ID>), y Apply sigue exigiendo
// sus salvaguardas. El registro es explícito, solo para el usuario actual y reversible.
//
// El análisis (scan) nunca importa este paquete (tests/nonet).
package desktop
