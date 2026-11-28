# Validación de quickstart.md

**Fecha**: 2026-11-19 · **Estación**: Ubuntu 26.04 amd64, Go 1.27.4, Docker 29.7.2 · **Toolchain legacy**: Go 1.20.14

| § | Escenario | Resultado | Evidencia |
|---|-----------|-----------|-----------|
| 0 | Preparación: llaves, build y base real | ✅ PASA | `server-analytic-db keygen` y `make build SA_DB_PUBKEY=…`. Base real construida con `--sources osv:Ubuntu,kev,epss,eol`: 2,7 M registros de OSV, 1 786 KEV, 405 655 EPSS y 317 EOL; **9,9 MB** comprimidos en 1 min 50 s |
| 1 | Validación de calidad | ✅ PASA | `go vet`, outfscheck (0 escrituras fuera de outfs), staticcheck 2026.2.2 (0), govulncheck ("No vulnerabilities found"), gosec high (0, tras validar rangos en 6 conversiones G115) y `make verify-nonet` |
| 2 | Build multiplataforma | ✅ PASA | `make build-all`: 10 binarios con `sha256sum -c SHA256SUMS` OK. Legacy: 5 objetivos compilan con Go 1.20.14 |
| 3 | Análisis con 6 problemas sembrados | ✅ PASA en 11 distros | `go test -tags integration ./tests/integration`: Debian 12, Ubuntu 24.04, Rocky 9, Alma 8, Oracle 8, Fedora 40, Amazon Linux 2023, openSUSE Leap 15, Alpine 3.20, Arch y una distro desconocida (modo genérico). Se detectan los 6 problemas, con permisos 0600/0700, secreto redactado, esquema válido, código de salida 3, primer progreso en menos de 10 s y ningún hueco de más de 5 s sin progreso |
| 4 | Interrupción (SIGINT) | ✅ PASA | `TestInterrupt`: `status: interrupted`, NDJSON con todos los hallazgos mostrados, dominios `partial` y ningún archivo fuera del output-dir |
| 5 | Sin privilegios y modo genérico | ✅ PASA | `TestUnprivilegedScan`: `privilege: limited` con `skipped_for_privilege` no vacío y sin abortar. La distro desconocida queda con `distro_family: generic` |
| 6 | Remediación guiada y diff | ✅ PASA | `TestRemediationCoverage` (SC-005): todas las reglas de severidad Media o superior tienen una variante específica con verificación para cada familia. Modo guiado probado con mensajes simulados y en una PTY real. `diff` y resumen "resueltos/pendientes/nuevos" (solo compara dominios comunes) |
| 7 | Flota | ✅ PASA | `TestFleet`: ranking, top de vulnerabilidades, avance entre rondas y 2 reportes rechazados (truncado y esquema 2.0) con motivo. `TestFleet200Reports`: **200 reportes en 0,56 s** (meta: < 2 min) |
| 8 | Base offline: importación, alteración y antigüedad | ✅ PASA | La base real se importa. El paquete alterado se rechaza con código 13 ("hash o tamaño no coincide") y la base anterior sigue activa. `TestStaleDBWarning`: "desactualizada (8 días)", `stale: true` |
| 9 | Matriz de plataformas | ⚠️ PARCIAL | Linux amd64: 11 distros en contenedores y análisis real de la estación. Compilación cruzada de linux/386, armv6, armv7 y arm64, windows/amd64, 386 y arm64, y darwin/amd64 y arm64. **Ejecución** en Windows y macOS: solo en CI (workflows `ci.yml` y `nightly.yml`), no ejecutada en esta estación. Legacy ejecutado en un contenedor CentOS 6 (fin de soporte detectado como Crítico; el reporte valida contra el esquema) |

## Pruebas adicionales con datos reales

- **Análisis real de la estación (sin root):**
  - 10 dominios, alrededor de 4 min;
  - los dominios de archivos y malware se cortan por timeout en `/home` con cachés de desarrollo, como está previsto: quedan como `partial` con su motivo;
  - los contadores en vivo coinciden con el resumen.
- **Paquetes reales contra OSV Ubuntu:**
  - 36 vulnerabilidades con corrección disponible (OpenJDK, coreutils, cloud-init…);
  - 697 paquetes con vulnerabilidades sin corrección publicada, agrupadas por paquete;
  - antes de las correcciones de versión fuente y kernels inactivos eran 28 984 hallazgos.
- **Cero red en ejecución:** análisis completo bajo `strace -f` y `unshare --net`, con 0 llamadas `connect`, `bind` o `listen` sobre AF_INET o AF_INET6.
- **Rendimiento:** 2 000 paquetes y 53 500 archivos en 0,88 s, con 11 MB de heap pico (SC-002: < 10 min, < 512 MB).

## Pendientes y limitaciones conocidas

1. **Release legacy: validado.** Con la constitución v1.2.0, los 2 hallazgos alcanzables que Go 1.20 no permite eliminar (GO-2025-3750, GO-2026-6865) están aceptados como "alcanzable, no explotable" en `legacy/SECURITY-TRIAGE.md`, firmado el 2026-11-19 por stealph (firma aplicada por Claude Code a pedido del responsable). `make validate-legacy` pasa: test, vet, cero red y revisión de govulncheck (107 hallazgos, 2 alcanzables aceptados) contra el KEV de la base 20261119.1736. La aceptación caduca si cambia la traza o el `go.sum` legacy.
2. **Pruebas de Windows y macOS:** el código específico (registro, netapi32, launchd/plist y firewall) compila y tiene pruebas de lógica con fixtures donde se puede, pero la ejecución real depende de los runners de CI.
3. **Builder de la base:** usa unos 6 GB de RAM con todos los ecosistemas de OSV (estación de trabajo). Las fuentes ALAS, ELSA y MSRC están probadas con fixtures, no contra los servicios reales en esta sesión.
4. **Reglas de hardening:** 87 reglas (48 de Linux común, 7 de distribución, 23 de Windows y 9 de macOS) frente a las aproximadamente 150 previstas en el plan.

## Paquete de distribución (`make paquete`)

- `dist/server-analytic-dev.zip` (123 MB): 10 binarios main, 5 legacy, base firmada `base/latest.sadb`, `ejecutar.sh`, `ejecutar.bat`, `LEEME.txt` y `SHA256SUMS` (verificado).
- Probado descomprimiendo el zip en contenedores sin red (Debian 12, Rocky 9, Alpine 3.20, CentOS 6): la base se importa sola, se genera `report.html` y ningún hallazgo apunta a la carpeta de la herramienta.
- Kernel 2.6.32 simulado: `ejecutar.sh` elige el binario legacy. Sin root: el análisis continúa e informa las verificaciones omitidas.
- Base construida sin ALAS, ELSA ni MSRC (DNS de la estación caído durante la construcción) ni MalwareBazaar (el endpoint público devuelve HTTP 410). `ejecutar.bat` no se ejecutó en Windows real.
