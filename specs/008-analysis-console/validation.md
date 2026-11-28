# Validación: consola de análisis interactiva (spec 008)

Fecha: 2026-11-24. Equipo: Ubuntu 26.04 (amd64), Go 1.27.4. Constitución v3.0.0.

## Remediación del `/speckit-analyze` antes de implementar

La remediación quedó en research R17.

| Hallazgo | Solución aplicada |
|---|---|
| C1: token visible en `/proc` (salvaguarda 3) | El navegador se abre sin token. La página pide un código de emparejamiento que solo aparece en la terminal. La URL con el token también se imprime solo allí. Ambos valen una vez, y cinco intentos fallidos cierran la consola. |
| C2: archivos temporales en macOS (salvaguarda 6) | Terminal.app se abre con `osascript` y los valores van como argv (`quoted form of`). El texto pasa en base64 (`here --text-b64`). No se crea ningún archivo. |
| C3: `outfscheck` y pruebas de imports | Todo lanzamiento de procesos está en `internal/desktop`. `internal/console` no ejecuta nada ni escribe en disco. `TestScanDoesNotImportDesktop` permite `console.go` y `here.go`, con la justificación (T075). |

## Puertas automáticas

| Puerta | Resultado |
|---|---|
| `make lint` (vet, outfscheck, staticcheck/golangci-lint, gosec) | **0 issues** |
| `go test ./...` | **PASS**: todas las unidades, incluidas console, console/ai, console/policy, broker/serve, inspect, marks, redact, desktop, cli, report, fixplan y fleet |
| `go test -tags integration ./tests/nonet/ ./tests/schema/` | **PASS**. `TestNoNetworkImports` no cambió. Se agregaron `TestConsoleImports`, `TestNoNetInSharedPackages` y `TestConsoleOnlyLoopback` (strace: bind, listen y connect solo en loopback; sin IA, ningún connect; no queda ningún proceso). El análisis bajo strace sigue con 0 llamadas de red. |
| `go test -tags integration -run TestConsole ./tests/integration/` (Debian 12, contenedor) | **PASS** (ver detalle abajo) |
| `make vuln-check` (govulncheck sobre los dos binarios) | **No vulnerabilities found** |
| Flavor legacy con go1.20.14 | Compila. No incluye la consola. |
| `tests/package/package_test.sh` | **PASS** |

### Prueba en contenedor (T070)

Se comprobó en Debian 12:

- el reporte del análisis queda con permisos `600 root`;
- la consola corre como usuario, con `uid ≠ 0`, y el broker como root vía `sudo`;
- `/api/reports` lee el reporte de root;
- la marca por la API devuelve `MARK-OK`, y "Comprobar ahora" devuelve una sugerencia;
- Ctrl+C escribe "Consola cerrada" y no queda el broker;
- el registro contiene `console_start`, `mark`, `inspect` y `console_stop`;
- en el segundo análisis, el hallazgo marcado sale en Info, con `operator_mark` y fuera del plan;
- el tercer análisis se hace con el archivo modificado: aparece `operator_mark_expired` y la
  severidad vuelve a la original.

### Criterios de éxito cubiertos por pruebas

| Criterio | Prueba |
|---|---|
| SC-001 | `TestBigIndex`: 50 000 hallazgos en menos de 2 s, con el índice comprimido en menos de 4 MB. |
| SC-003 | `TestDeadline` y el plazo del broker. En el equipo real: 0,77 s. |
| SC-004 | `TestSignalsTable`. |
| SC-006 | `TestActions`: el comando sale del reporte, nunca del cuerpo de la petición. `TestHereHeader` y `TestValidation`: `here` no escribe en la shell. |
| SC-007 | `TestConsoleAuth`, `TestBootstrapTokenOnce` y `TestPairLockout`. |
| SC-008 | `TestConsoleOnlyLoopback`. |
| SC-009 | `TestRedactBeforeAI`. |
| SC-010 | `TestPromptInjectionHasNoEffect`. |
| SC-011 | Pruebas de solo lectura existentes, más `outfscheck`. |
| SC-012 | `TestApply` (marks), `TestApplyOperatorMarks` y la prueba en contenedor. |

## Prueba de humo en este equipo (quickstart §2–§4, sin abrir ventanas)

La consola se ejecutó con `server-analytic-console --no-browser --no-sudo` sobre el reporte real
`stealph-MS-7C91-20261124-154709`: 7 479 hallazgos, `report.json` de 26 MB, esquema 1.3.0.

| Paso | Resultado |
|---|---|
| Inicio | Muestra la dirección, el código de emparejamiento, la URL de un solo uso, "sin privilegios: cobertura reducida" e "IA: no configurada". |
| `/api/reports` | 3 reportes del mismo equipo, con totales. |
| Índice | 2,6 MB sin comprimir y **345 KB comprimido**, con 7 479 filas. |
| `/api/diff` contra el reporte anterior | 14 nuevos, 7 465 persistentes y 0 resueltos. |
| "Comprobar ahora" sobre un hallazgo de malware heurístico | **0,77 s**. |
| `Host: evil.example` | 421. |
| Sin cookie | 401. |
| Ctrl+C | "Consola cerrada (Ctrl+C)", sin broker vivo. El registro tiene `console_start`, `inspect` y `console_stop`. |

**Lo que mostró "Comprobar ahora" en el equipo real.** Los hallazgos de "malware"
(`reverse_shell_bash`) son copias de `tests/integration/seed.sh` guardadas por el historial de
archivos de Claude Code en `~/.claude/file-history/…`. Es justo el caso de la queja original
("me dice que son malware pero puede que no"). La comprobación mostró:

- el archivo existe y no cambió;
- no tiene dueño;
- no hay procesos ni persistencia;
- sin privilegios no ve el ejecutable de 405 procesos de otros usuarios, y lo dice.

La sugerencia fue "Sin decidir" (señales +1 heurística y +2 sin dueño). Como no pudo ver todos
los procesos, no afirma "sin actividad". Con `sudo` vería todo. El operador puede marcarlo como
"Falso positivo" con un motivo.

## Pendiente

- **Validación manual en el escritorio real** (quickstart §2–§6 con navegador): página de
  emparejamiento, filtros y gráficas, "Abrir carpeta" y "Abrir terminal aquí" en GNOME, y la IA
  con su vLLM.
- **Validación manual en macOS y Windows** (quickstart §7): `open -R`, Terminal.app con
  `osascript`, `codesign`, `explorer /select`, `conhost` y WinVerifyTrust. Igual que en la
  spec 007, solo hay pruebas de armado de argv, que pasan.
- La prueba de rendimiento de filtros en el navegador con 50 000 hallazgos (SC-001, parte de la
  página) es manual (quickstart §3.6). El índice de 50 000 hallazgos se arma en menos de 2 s.

## Revisión de código (`/code-review`, T074)

La revisión se hizo sobre `internal/console`, `internal/broker`, `internal/inspect`,
`internal/marks`, `internal/redact`, `internal/desktop`, los comandos nuevos de `internal/cli` y
`cmd/server-analytic-console`, contra las 10 salvaguardas de la consola y las reglas de
"IA opcional". Encontró 10 problemas y los 10 están corregidos.

| # | Gravedad | Hallazgo | Corrección | Prueba |
|---|---|---|---|---|
| 1 | Importante | Una llamada al broker cancelada o lenta (pestaña recargada, primer inventario) dejaba el cliente muerto. Las siguientes llamadas daban 500 y el registro dejaba de escribirse (salvaguarda 9). | Una goroutine lee y entrega las respuestas por ID, y una respuesta tardía se descarta. Las llamadas de la consola usan `context.WithoutCancel`. El inventario de paquetes se precarga en segundo plano: "Comprobar ahora" nunca espera más que su plazo, y si el inventario no está listo, lo dice. | `TestCancelledCallKeepsClientUsable`, `TestOwnerUnknown` |
| 2 | Importante | Con IA configurada, el sondeo de `/api/ai/status` cada 60 s contaba como actividad y la consola nunca se cerraba por inactividad (salvaguarda 4). | Los sondeos automáticos (latido y estado de la IA) solo renuevan el latido. | `TestIdleAndHeartbeat` |
| 3 | Importante | Ejecutar `server-analytic-console` directamente saltaba la comprobación de terminal interactiva (salvaguarda 1). | `console.Main` también exige una TTY en stdin y stdout. Las pruebas de red y de contenedor usan `script(1)`. | `TestConsoleOnlyLoopback`, `TestConsole` |
| 4 | Importante | Deshacer una marca que el análisis ya había escrito en el reporte no se veía hasta el siguiente análisis. | El broker quita las marcas del reporte (`marks.Unapply`: severidad original y título sin el sufijo) y aplica las actuales, en el índice y en el detalle. La página recarga el índice. | `TestUnmarkOverReportMark` |
| 5 | Importante | Una marca de archivo seguía valiendo si el hash actual faltaba (archivo ilegible o reemplazado). | Si la marca tiene hash y el actual es distinto o falta, vence. No se puede marcar un hallazgo de malware sin hash, y el rechazo queda en el registro. | `TestMissingHashExpires`, `TestUnmarkOverReportMark` |
| 6 | Importante | Los proveedores en CGNAT (100.64/10) o link-local contaban como locales: sin `allow-remote` y sin aviso. | Solo cuentan como locales loopback y RFC 1918/ULA. Todo lo demás exige `allow-remote`. | `TestClassify` |
| 7 | Importante | El chat se rompía tras unas pocas respuestas largas, porque el cuerpo de la petición tiene un límite de 64 KiB. | `/api/ai/ask` acepta 2 MiB (`ai.Build` recorta al presupuesto) y la página manda como mucho 48 000 caracteres de historial. | Pruebas de `ai_api_test.go` |
| 8 | Importante | Una llave privada real detrás de un encabezado PEM ya enmascarado llegaba a la IA sin enmascarar. | Cada bloque PEM se enmascara por separado. Un encabezado ya enmascarado se salta sin tragarse lo que sigue. | `TestMaskSecondPEMAfterMasked` |
| 9 | Menor | Carrera de datos en `Client.model` entre el sondeo de estado y el chat. | `Client.model` queda protegido por un mutex. | `go test -race ./internal/console/...` |
| 10 | Menor | Las acciones rechazadas (`local.check` de otro equipo o con ruta inválida, desmarcar con error, marca inválida) no quedaban en el registro. | Ahora se registran con `refused` o `failed`. | `TestActions`, `TestUnmarkOverReportMark` |

**Después de las correcciones:**

- `make lint`: 0 issues.
- `go test ./...`: PASS.
- `go test -race` en console, broker y marks: PASS.
- `TestConsoleOnlyLoopback` y `TestConsole` (contenedor): PASS.
