# Validación: menú simplificado de dos opciones

**Fecha**: 2026-11-19 · **Estación**: Ubuntu 26.04 amd64, Go 1.27.4, Go 1.20.14, Docker 29.7.2

## Escenarios de quickstart.md

| § | Escenario | Resultado | Evidencia |
|---|-----------|-----------|-----------|
| 1 | El menú muestra 2 opciones | ✅ PASA | `printf '0\n' \| make`: `1) Build package for servers`, `2) Scan this machine`, `0) Exit`, `Advanced targets: make help`; código 0 |
| 2 | Preparar desde un clon limpio | ✅ PASA | Copia limpia, sin `keys/`, `dist/`, `bin/` ni estado, y `printf '1\n\n0\n' \| make`: las llaves se crean (`created: sa-db sa-release`), la base se construye, se valida todo (1m44s, con integración), luego build y firma, y se genera el zip de 72 MB en 131 s. Muestra el aviso de llaves nuevas y no pide ninguna entrada |
| 3 | Segunda corrida más rápida | ✅ PASA | La primera corrida completa tardó 113 s y la segunda 31 s (27 %): `Keys reused`, `Database reused`, `Validate … tests unchanged` (11 s: solo govulncheck y legacy) |
| 4 | Una validación fallida bloquea el zip | ✅ PASA (con fallas reales) | 3 corridas reales fallaron en `Validate`: pruebas (falso positivo de aislamiento, corregido), lint (87 avisos, corregidos) y triage legacy (traza cambiada). En las 3 hubo `FAILED`, `Action:`, la cola del log, `No package was created` y código 1. Además, `tests/package` lo verifica con etapas simuladas (`cmp` del zip previo) |
| 5 | Fuentes de la base caídas | ✅ PASA | `DB_SOURCES=kev,epss,eol,osv:NoExiste` → `[2/6] Database ..... WARN … 1 source unavailable: osv`, y el zip se genera |
| 6 | Ctrl+C | ✅ PASA (simulado) | `tests/package`: TERM durante `Build` → `INTERRUPTED`, código 130, sin `*.tmp`. En una corrida real detenida durante `Database`, `dist/db/latest.sadb` quedó intacto |
| 7 | Analizar este equipo | ✅ PASA | Opción 2 sin root: aviso `Not running as root…`, incidencias en vivo y luego `Scan finished (status: complete)`, contadores y ruta de `report.html`. Sin base: `No vulnerability database yet: run option 1 first…` |
| 8 | El zip en un servidor sin red | ✅ PASA | `docker run --network none debian:12 ./run.sh`: mensajes en inglés, base importada sola, `reports/<host>-<fecha>/report.html`, salida en vivo en español. `sha256sum -c SHA256SUMS` sin errores, 5 binarios legacy, 15 SBOM y 0 `*.key`. La firma de `SHA256SUMS` verifica con `release.pub` y un `SHA256SUMS` alterado se rechaza |
| 9 | Objetivos individuales | ✅ PASA | `make -n` de test, lint, build-all, scan, release y clean resuelven. `make paquete` invoca `scripts/package.sh` |

## Calidad

- `go test ./...`: pasa, incluidos `dbbuilder` (sign), `internal/tools/scansummary` y `tests/package` (16 comprobaciones).
- `make lint LINT_STRICT=1`: go vet, outfscheck, staticcheck y golangci-lint con **0 issues**. Antes de esta funcionalidad, golangci-lint no estaba instalado y `lint` solo avisaba. Al hacerlo obligatorio aparecieron 87 avisos:
  - **corregidos en código**: `Close` sin chequear en escrituras del builder (la base compactada y la caché de descargas), descompresión sin límite de las reglas YARA (G110) y 2 sugerencias de staticcheck;
  - **justificados con `#nosec` en la línea**: G101 (ids de regla y textos, no credenciales), G204 (`sysexec`: lista cerrada), G301/G306 (artefactos públicos), G703 (rutas del operador);
  - **excluidos en `.golangci.yml` con motivo**: gosec y errcheck en pruebas, `fmt.Fprint*` y las reglas de revive solo de estilo (`exported`, `unused-parameter`, `redefines-builtin-id`).
- `make validate-legacy`: ahora incluye staticcheck (0) y gosec (6 G703 justificados en `legacy/cmd/server-analytic-legacy/main.go`; rutas de flags del operador).
- `make vuln-check`: "No vulnerabilities found".

## Triage legacy revalidado

`scripts/legacy-triage.sh` rechazó GO-2025-3750 por la condición 6: la traza cambió (traza-sha firmada `096d13119bb2`, nueva `daf304715490`).

- **Causa**: govulncheck se actualizó a v1.10.0 (`make tools`, `@latest`). Ahora lista las 15 trazas de funciones de `os` del mismo CVE, no solo la primera. La entrada OSV (modificada el 2025-06-11) y el código legacy no cambiaron.
- **Análisis**: sigue vigente. CVE-2025-0913 solo aplica en Windows a `O_CREATE|O_EXCL` sobre un symlink colgante, y `grep -rn "O_EXCL\|CreateTemp\|MkdirTemp\|TempFile" legacy/` está vacío.
- **Firma**: el responsable (stealph) autorizó actualizar la fila y volver a firmar. `legacy/SECURITY-TRIAGE.md` tiene la nueva traza-sha, las 15 trazas y una nota de revalidación del 2026-11-19.

## Otras correcciones durante la validación

- `tests/make/menu_test.sh` esperaba el menú viejo de 17 opciones en español. Se actualizó al contrato de 2 opciones en inglés, con `package`, `analyze` y `paquete` en `make help`.
- `TestSeededScan` (integración) fallaba porque, desde que la herramienta excluye su propia carpeta, un análisis en contenedor dura menos de 1 s y no alcanzaba a emitir un `progress`. Ahora `Bus.Heartbeat` publica un `progress` inmediato al arrancar (prueba `TestHeartbeatImmediate`).
- La creación de la llave de release (nueva) forzaba la reconstrucción de la base. Ahora solo la fuerza la creación de `sa-db`.
