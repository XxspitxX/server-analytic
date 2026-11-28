# Implementation Plan: Consola de análisis interactiva con IA local

**Branch**: `008-analysis-console` | **Date**: 2026-11-24 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `/specs/008-analysis-console/spec.md`

## Summary

Se agrega una **consola de análisis local**: una página web servida solo en 127.0.0.1 mientras
el operador la tiene abierta. Sirve para:

- explorar los hallazgos con filtros, tablas y gráficas enlazadas;
- **comprobar en vivo** si una alerta es real: estado del archivo, procesos reales con su
  cadena de padres, conexiones, persistencia, señales y una sugerencia de veredicto;
- marcar falsos positivos;
- **actuar en el equipo**: abrir la carpeta, abrir la terminal ahí con el comando a la vista o
  iniciar la sesión paso a paso;
- consultar una **IA opcional** configurada en YAML (vLLM o cualquier servidor compatible con
  OpenAI).

**Enfoque técnico** (research R1): **separación de privilegios**.

- **Un binario nuevo, `server-analytic-console`**, que corre siempre como el usuario de
  escritorio. Tiene el servidor HTTP, la página embebida, el cliente de IA y el lanzador del
  navegador, el explorador y la terminal.
- **Un broker, `server-analytic console-broker`**, que es un comando oculto del binario actual
  y, por lo tanto, no tiene código de red. Corre con `sudo` cuando el operador lo acepta. Lee
  los reportes `0600`, hace la comprobación en vivo, guarda las marcas y escribe el registro
  auditable.

Ambos se comunican por un pipe con un protocolo cerrado (contracts/broker-protocol.md). El
binario del análisis sigue sin `net/http`. El proceso con red nunca tiene root.

Las marcas del operador entran al análisis: los hallazgos marcados pasan a Info y salen del
plan, y la marca deja de valer si el archivo cambia. El esquema del reporte pasa a la 1.4.0.

## Technical Context

**Language/Version**: Go 1.27 (toolchain go1.27.4). El flavor legacy (go1.20) no cambia y no
incluye la consola. La página usa HTML, CSS y JavaScript propios, embebidos con `go:embed`.

**Primary Dependencies**: ninguna nueva.

- Biblioteca estándar: `net/http` y `crypto/rand`, solo en `server-analytic-console`.
- Ya en `go.mod`:
  - `go.yaml.in/yaml/v3` (configuración);
  - `gopsutil/v4` (procesos y sockets, vía `detectors/sysinfo`);
  - `santhosh-tekuri/jsonschema` (validar reportes de flota, vía `schemacheck`);
  - `x/term`.
- Código interno: `internal/provenance` (spec 006), `internal/desktop` (spec 004),
  `internal/findings`, `internal/fleet` y `internal/apply` (`ResolveShell`).

**Storage**: archivos locales.

- `<data-dir>/marks/marks.json` (`0600`, escritura atómica, lock de `outfs`).
- `<data-dir>/console/actions.ndjson` (append-only, `0600`).
- `console.yaml`, en la configuración del usuario. Solo se lee.
- Los reportes existentes, de solo lectura.
- `localStorage` del navegador, solo para recordar los filtros.

**Testing**:

- `go test`: unidades con `httptest`, pipes en memoria y fakes de `SystemSource`.
- `tests/nonet`: imports y strace bajo `unshare --net`.
- `tests/integration`: contenedor con shim de `sudo`.
- `tests/schema`: 1.4.0.
- Prueba estática de los JS embebidos.
- Validación manual en macOS y Windows (quickstart §7).

**Target Platform**:

- Linux, completo: x86_64 y arm64.
- macOS y Windows: implementados (abrir carpeta, terminal y firma). Su validación es manual,
  como en la spec 007.
- La consola está pensada para equipos con escritorio y navegador. En servidores sin escritorio
  siguen el reporte estático y `fix`.

**Project Type**: CLI con un segundo binario que sirve una aplicación web local de una sola
página.

**Performance Goals**:

- Filtros en menos de 1 s con 5 000 hallazgos y en menos de 3 s con 50 000 (SC-001).
- Comprobación en vivo en menos de 10 s (SC-003).
- Índice de 50 000 hallazgos en unos 2 MB comprimidos (research R6).

**Constraints**:

- Solo loopback, token de un solo uso, control de `Host` y `Origin`, CSRF y CSP estricto
  (research R3).
- Sin recursos externos.
- El front nunca tiene root, y el broker nunca tiene red.
- Las únicas conexiones son el puerto propio y el proveedor de IA configurado.
- El texto de la IA nunca se ejecuta.
- El análisis sigue 100 % sin red y de solo lectura.

**Scale/Scope**:

- Reportes de hasta 50 000 hallazgos y vista de flota de hasta 200 reportes.
- 5 historias, 43 requisitos.
- Unos 14 paquetes o archivos nuevos y unos 10 modificados (ver Project Structure).

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

Constitución v3.0.0.

| Principio o regla | Cómo lo cumple el diseño | Estado |
|---|---|---|
| **I. Sin puertos salvo la consola** | Solo `server-analytic-console` escucha, en 127.0.0.1 o ::1 y sin opción de interfaz (R3). El análisis, los reportes, `fix` y Apply no cambian. | ✅ |
| **I. Salvaguardas de la consola 1 a 10** | | ✅ |
| 1. Inicio explícito | Solo con el comando `console` en una TTY. `scan`, cron y el enlace no la inician. | ✅ |
| 2. Loopback | `net.Listen` en 127.0.0.1. Solo el puerto es configurable. | ✅ |
| 3. Token y origen | El token de arranque se anula al usarlo. Cookie `SameSite=Strict`, control de `Host` y `Origin`, `X-SA-CSRF` y sin CORS. | ✅ |
| 4. Temporal | Ctrl+C, inactividad y falta de latido. Con EOF, el broker termina (R4). | ✅ |
| 5. Desactivable | Políticas `no-console` y `no-console-ai` (R9). | ✅ |
| 6. No modifica | El broker solo escribe en `marks/` y `console/`. El front no escribe en disco: las exportaciones las descarga el navegador. | ✅ |
| 7. No corrige | El protocolo no tiene operaciones de ejecución. `here` nunca escribe en la shell. La sesión paso a paso pasa por la terminal con Apply (S1 a S10). | ✅ |
| 8. Mismo equipo | `local.check` compara el `host_id`. Las rutas y los comandos salen del reporte vía el broker, no de la página. | ✅ |
| 9. Auditable | `console/actions.ndjson` con todos los eventos. La IA solo registra metadatos. | ✅ |
| 10. Autocontenida | `go:embed`, CSP `default-src 'none'`. Los datos se insertan con `textContent` (prueba estática). | ✅ |
| **I. IA opcional** | Apagada sin proveedor. Solo desde la consola. `allow-remote` comprobado sobre las IPs resueltas, con la IP fija en el dialer y sin proxy. Doble enmascarado. La respuesta solo se muestra. Datos delimitados como no confiables. No administra el servidor de IA ni guarda respuestas (R11). | ✅ |
| **II. Binario único multiplataforma en Go** | Hay un segundo binario estático (`CGO_ENABLED=0`), igual que `server-analytic-db`. El análisis sigue siendo un solo binario autosuficiente. La consola es un complemento opcional que viaja en el mismo paquete. Ver Complexity Tracking. | ✅ justificado |
| **III. Solo lectura** | La consola entra en la lista de modos de solo lectura: `inspect` solo lee. S4: los comandos que muestra `here` salen del reporte, y la IA nunca es fuente de comandos ni de Apply. Legacy sin consola. | ✅ |
| **IV. Marcas del operador** | El motivo es obligatorio. Las marcas son por equipo, quedan en el registro y se pueden deshacer. El hallazgo sigue visible en Info y fuera del plan. La marca caduca si cambia el `sha256`. Nunca las pone la herramienta ni la IA (R13). | ✅ |
| **IV. Paso a paso desde la consola** | `/api/start-steps` → `desktop.OpenTerminal` → `fix --link-session`. | ✅ |
| **V. Estándares** | No agrega dominios: reutiliza la procedencia (006), la persistencia y gopsutil. | ✅ |
| **VI. Reportes** | Esquema 1.4.0 aditivo. Se valida en `tests/schema`. La flota reutiliza `fleet.Aggregate`. | ✅ |
| **VII. Seguridad de la herramienta** | Sin dependencias nuevas. La excepción de envío de datos es solo hacia el proveedor configurado. Hay pruebas de token, origen, rebinding, escape, inyección de rutas e IDs, enmascarado e inyección de prompt (R16). `govulncheck` y `gosec` también corren sobre `cmd/server-analytic-console`. | ✅ |
| **VIII. Menú Make** | `make build`, `make build-all` y `dist` incluyen el binario nuevo. Se agrega `make console` como objetivo individual. El menú no cambia: la consola no es una corrección, y el menú no ofrece correcciones. | ✅ |
| **Idioma** | La consola, en español. `here` y la sesión paso a paso, con su navegación en inglés. | ✅ |
| **Puertas: Pruebas de red** | `TestNoNetworkImports` intacta. Nuevos `TestConsoleImports` y `console_strace_test` (R16). | ✅ |

**Resultado: PASS.** La única desviación justificada es el segundo binario (Principio II), en
Complexity Tracking.

**Re-check después del diseño (Phase 1): PASS.**

- Los contratos no exponen ninguna operación de ejecución (broker-protocol, "Lo que el
  protocolo NO tiene"; console-http-api, "Garantía").
- Las rutas y los comandos de las acciones locales salen del reporte vía el broker.
- El YAML no guarda claves de API.

## Project Structure

### Documentation (this feature)

```text
specs/008-analysis-console/
├── plan.md              # este archivo
├── research.md          # R1–R16
├── data-model.md        # esquema 1.4.0, marcas, registro, índice, inspect, YAML
├── quickstart.md        # validación
├── contracts/
│   ├── console-cli.md       # console, inspect, console-broker, here
│   ├── broker-protocol.md   # protocolo consola ↔ broker
│   ├── console-http-api.md  # API página ↔ consola
│   └── console-config.md    # console.yaml
├── checklists/requirements.md
└── tasks.md             # /speckit-tasks
```

### Source Code (repository root)

```text
cmd/
├── server-analytic/                 # sin cambios de imports (sigue sin net/http)
└── server-analytic-console/main.go  # NUEVO: binario de la consola (front)

internal/
├── console/                 # NUEVO (solo lo importa cmd/server-analytic-console)
│   ├── server.go            # arranque, listener loopback, cierre, inactividad y latido
│   ├── auth.go              # token de arranque, cookie, CSRF, Host/Origin, cabeceras
│   ├── api.go               # rutas /api/* (contracts/console-http-api.md)
│   ├── actions.go           # open-folder, open-terminal, start-steps (vía desktop)
│   ├── fleet.go             # /api/fleet/load (schemacheck + fleet.Aggregate)
│   ├── policy/policy.go     # no-console / no-console-ai (sin red; también lo importa cli)
│   ├── brokerproc.go        # lanza sudo + console-broker y maneja el pipe
│   ├── static/              # index.html, app.css, app.js, table.js, charts.js, detail.js, chat.js, fleet.js
│   └── ai/
│       ├── config.go        # console.yaml estricto (contracts/console-config.md)
│       ├── netcheck.go      # clasificación local/privada/remota, IP fija, sin proxy
│       ├── client.go        # /v1/models, /v1/chat/completions con SSE
│       └── prompt.go        # instrucciones fijas, bloque de datos delimitado, recorte
├── broker/                  # NUEVO, sin red. Lo importan los dos binarios: solo tipos y cliente
│   ├── protocol.go          # tipos compartidos (petición/respuesta/errores, índice, Mark)
│   ├── client.go            # lado consola: cliente sobre el pipe
│   └── serve/serve.go       # lado broker: operaciones y validación. Solo lo importa
│                            #   cli/console_broker.go, para que la consola no arrastre
│                            #   inspect/detectors/sysexec (TestConsoleImports)
├── inspect/                 # NUEVO, sin red: comprobación en vivo, señales y sugerencia (R7, R8)
├── marks/                   # NUEVO, sin red: almacenamiento y aplicación a hallazgos (R13)
├── redact/                  # NUEVO, sin red: enmascarado de secretos compartido (R11)
├── desktop/                 # + open_{linux,darwin,windows}.go (carpeta), launcher por SO,
│                            #   terminal macOS/Windows, abrir navegador
├── cli/
│   ├── console.go           # comando `console` (políticas, TTY, no-root, exec del binario)
│   ├── console_broker.go    # comando oculto `console-broker`
│   ├── inspect.go           # comando `inspect`
│   ├── here.go              # comando oculto `here`
│   └── scan.go              # aplica marcas antes del plan
├── fleet/fleet.go           # + función exportada que agrega reportes ya leídos
├── sysexec/allowlist_*.go   # + codesign/spctl (darwin), Get-AuthenticodeSignature (windows)
├── detectors/filesystem/secrets.go  # usa internal/redact (patrones compartidos)
└── report/templates/        # etiqueta "marcado por el operador" en HTML y MD

pkg/reportschema/
├── types.go                 # OperatorMark, ExpiredMark; SchemaVersion = "1.4.0"
└── fixplan/fixplan.go       # salta hallazgos con operator_mark

schemas/report.schema.json   # campos 1.4.0

tests/
├── nonet/imports_test.go         # + TestConsoleImports
├── nonet/console_strace_test.go  # NUEVO
├── integration/console_test.go   # NUEVO
└── schema/schema_test.go         # + 1.4.0

Makefile, package/run.sh, package/run.bat, package/README.txt,
docs/USO.md, docs/ARQUITECTURA.md, README.md     # binario nuevo, `console`, precisión "sin red"
```

**Structure Decision**: es un proyecto Go único, con un segundo comando en `cmd/`, igual que
`server-analytic-db`.

- **Paquetes del front.** Todo el código con red queda en `internal/console/...`, y solo lo
  importa `cmd/server-analytic-console`.
- **Paquetes compartidos.** `broker`, `inspect`, `marks` y `redact` no importan nada de red.
  `TestConsoleImports` y `TestNoNetworkImports` vigilan las dos direcciones.

## Fases de implementación (orientación para /speckit-tasks)

1. **Base, sin red:**
   - `redact`, `marks` y el esquema 1.4.0;
   - `fixplan` salta las marcas;
   - `scan` aplica las marcas;
   - plantillas HTML y MD.

   Al terminar esta fase, las marcas ya funcionan editando `marks.json` en las pruebas.
2. **Broker y protocolo:**
   - `broker/` (`serve` y `client`);
   - `cli/console_broker.go`;
   - `reports.list`, `report.index`, `finding.get`, `marks.*`, `report.diff`, `local.check` y
     `audit`.
3. **Consola mínima (US1):**
   - `cmd/server-analytic-console`, `console/server.go`, `auth.go`, `api.go` y `policy.go`;
   - `cli/console.go`;
   - página con tabla, filtros, gráficas, detalle, exportar y comparar.
4. **Comprobación en vivo y marcas (US2):**
   - `inspect/`, `cli/inspect.go` y la firma en `sysexec`;
   - UI de la ficha, las señales y las marcas.
5. **Acciones locales (US3):**
   - `desktop` (carpeta, launcher, macOS y Windows) y `cli/here.go`;
   - `/api/open-*` y `/api/start-steps`.
6. **IA (US4):** `console/ai/*`, `/api/ai/*` y la UI del chat con "Datos enviados".
7. **Flota (US5):** exportar en `fleet`, `/api/fleet/load` y la UI.
8. **Pulido:**
   - `nonet` e integración;
   - Makefile, `dist`, `run.sh` y `run.bat`;
   - documentación;
   - validación manual en macOS y Windows.

**Dependencia con la spec 006** (en curso en otra sesión, 24 de 70 tareas):

- `inspect` usa `provenance.Resolver`, que ya existe en el árbol, y `malware_intel.links` del
  reporte cuando esté.
- Si la 006 no terminó, `inspect` funciona igual: toma la base de diferencias vacía y el dueño
  del inventario sin integridad. La señal `owned_intact` exige `integrity = ok`, así que sin
  la 006 no se activa, y la sugerencia tiende a "Sin decidir", nunca a un falso "Probable falso
  positivo".

## Complexity Tracking

| Desviación | Por qué hace falta | Alternativa más simple descartada porque |
|---|---|---|
| **Segundo binario `server-analytic-console`** (Principio II: "un único binario") | Es la única forma de que el binario del análisis siga sin código de red, con la prueba de imports intacta, y de que el proceso con red nunca tenga root. El análisis sigue siendo un solo binario autosuficiente. La consola es un complemento opcional del mismo paquete, como `server-analytic-db`. | Un solo binario con `net/http` obliga a debilitar `TestNoNetworkImports` y mezcla el parser HTTP y de IA con el código que corre con root. |
| **Dos procesos con un protocolo propio** | Separan los privilegios: lectura de reportes `0600` y comprobación en vivo con root, sin red, frente a HTTP e IA sin root. | Con todo como root, el servidor HTTP y el navegador correrían con root. Con todo sin root, no se pueden leer los reportes del análisis con `sudo` ni ver procesos de otros usuarios. |
| **Windows: el broker no se eleva aparte** | No hay `sudo`. Abrir un broker elevado con UAC y pipes entre niveles de integridad agrega mucha complejidad. | Se documenta: en Windows conviene ejecutar la consola sin elevar, con cobertura reducida y avisada en la página, o desde una terminal elevada, sabiendo que el front también queda elevado. Se revisa si hace falta. |
