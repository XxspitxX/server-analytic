# Research: Menú simplificado de dos opciones

No quedaron marcadores NEEDS CLARIFICATION en el Technical Context. Estas son las decisiones de
diseño y lo que se descartó.

## R1. Orquestación: un script de etapas en POSIX sh

- **Decision**: `scripts/package.sh` ejecuta las etapas en orden. Cada etapa:
  - muestra una línea de progreso en inglés (`[3/6] Validating ... OK (2m14s)`);
  - manda la salida completa de las herramientas a `dist/logs/<etapa>.log`.

  Si una etapa falla, se imprimen las últimas 20 líneas de su log, la acción sugerida en inglés y
  la ruta del log, y el proceso termina sin tocar el zip. `make package` invoca el script.
- **Rationale**:
  - El Makefile ya tiene cada paso como objetivo; el script solo los encadena y lleva el estado.
  - Mandar la salida de las herramientas al log deja la pantalla corta y en inglés (SC-007), sin
    traducir mensajes de herramientas de terceros.
  - POSIX sh es lo que ya usa `scripts/menu.sh`.
- **Alternatives considered**:
  - Encadenar todo dentro del Makefile: el resumen por etapa y el manejo de Ctrl+C quedan
    ilegibles en recetas de make.
  - Un orquestador en Go: un binario más que compilar antes de poder compilar.

## R2. Orden de etapas: la base va antes de las validaciones

- **Decision**: las etapas son, en este orden:
  1. `keys`;
  2. `database`;
  3. `validate`;
  4. `build`;
  5. `sign`;
  6. `zip`.
- **Rationale**: `validate-legacy` exige el `kev.json` de una base activa (condición 4 de la
  constitución: un hallazgo en CISA KEV no se puede aceptar). En un clon limpio no existe ninguno.

  La etapa `database` importa `dist/db/latest.sadb` en un directorio de datos propio
  (`dist/.work/data`) y pasa ese `kev.json` a la validación. Las validaciones siguen ocurriendo
  antes de compilar y de armar el zip (FR-003). Se actualizó FR-002 en la spec.
- **Alternatives considered**:
  - Usar `server-analytic-data/` del repo: depende de que alguien haya importado una base a mano
    antes.
  - Bajar el KEV por separado: duplica lógica del builder.

## R3. Base vigente durante 7 días

- **Decision**: se reconstruye si `dist/db/latest.sadb` no existe o tiene más de 7 días. La
  antigüedad se toma de la fecha de modificación del archivo (`find -mtime +6`).
  - Si la reconstrucción falla y hay una base vieja, se usa la vieja y el resumen lo marca como
    `WARN`.
  - Si no hay ninguna base, la etapa falla y se detiene todo.
- **Rationale**:
  - Es el mismo umbral con que el análisis marca la base como desactualizada.
  - La fecha del archivo basta: el builder escribe el archivo al terminar.
  - El builder es no estricto, así que las fuentes caídas se listan en el resumen, que lee la
    línea "fuentes fallidas" del log.
- **Alternatives considered**: leer `generated_at` del manifiesto con `server-analytic-db
  inspect` es más exacto, pero agrega un parseo más sin cambiar el resultado práctico.

## R4. Validaciones completas y reutilización segura

- **Decision**: la etapa `validate` ejecuta:
  - `tools`, solo si falta `staticcheck`, `govulncheck`, `golangci-lint` o `cyclonedx-gomod` en
    `PATH` o en `$(go env GOPATH)/bin`;
  - `test`, `lint`, `vuln-check` y `verify-nonet`;
  - `validate-legacy`, con `KEV_JSON` de R2;
  - `test-integration`, solo si `docker info` o `podman info` responde. Si no responde, la etapa
    queda `SKIPPED` en el resumen.

  `validate-legacy` incluye ahora `staticcheck` y `gosec` sobre `legacy/`, como exige el
  Principio VII ("aplican al flavor legacy sin excepción"). Hasta ahora solo corría test, vet,
  cero red y el triage.

  **Reutilización**: se calcula un hash de las fuentes (todos los `*.go`, `go.mod`, `go.sum`,
  `legacy/` y `schemas/`) más las versiones del toolchain y de los analizadores (`go version`,
  `go1.20.14 version`, `staticcheck -version`, `golangci-lint version`, `gosec -version`). Así,
  un analizador o un Go más nuevo obliga a validar de nuevo. Si coincide con el de la última
  validación exitosa
  (`dist/.state/validated`), se omiten `test`, `lint` y `test-integration`. **Siempre** se
  vuelven a ejecutar `vuln-check` y `validate-legacy`, porque aparecen vulnerabilidades nuevas
  sin que cambie el código.
- **Rationale**:
  - Cumple la puerta de release de la constitución (VII y "Flujo de desarrollo").
  - SC-004 (una segunda corrida en menos de la mitad del tiempo) sería imposible si las pruebas
    en contenedores se repitieran sin cambios en el código.
  - Las herramientas faltantes se instalan solas (edge case) y no se omiten en silencio. Hoy
    `lint` solo avisa si falta golangci-lint; dentro del paquete eso pasa a ser obligatorio.
- **Alternatives considered**: repetir todo siempre es lo más simple, pero son de 15 a 30 minutos
  por corrida aunque no cambie nada.

## R5. Firma del paquete y SBOM (Principio VII)

- **Decision**: se genera una **segunda** llave, `keys/sa-release.key`/`.pub`, solo para firmar
  `SHA256SUMS` del paquete. Para eso se agrega el subcomando `server-analytic-db sign --key
  <llave> <archivo>`, que escribe `<archivo>.minisig` reutilizando `vulndb.Sign`.
  - La llave pública de release viaja en el zip (`release.pub`) para auditoría.
  - Se genera un SBOM CycloneDX por binario con `cyclonedx-gomod bin` en `sbom/`.
  - La llave de la base y la de release se crean solas en la etapa `keys`; el usuario no las
    maneja.
- **Rationale**:
  - La constitución exige firma, checksums y SBOM en todo release, con los binarios legacy
    incluidos. El zip es lo que se distribuye, así que es el release.
  - Separar las llaves limita el daño si una se filtra: con la de release no se puede firmar una
    base, y con la de la base no se puede firmar un paquete.
  - `vulndb.Sign` ya existe: no hay dependencia nueva.
- **Alternatives considered**:
  - Una sola llave para todo: más simple, pero mezcla dos propósitos.
  - Exigir `minisign` instalado: es una herramienta más que el usuario tendría que instalar.

## R6. Toolchain legacy ausente: se detiene

- **Decision**: si no está `go1.20.14`, la etapa `validate` lo instala sola
  (`go install golang.org/dl/go1.20.14@latest && go1.20.14 download`) junto con las demás
  herramientas. Si la instalación falla, el proceso se detiene con esa acción como sugerencia.
  Nunca se arma un zip sin binarios legacy.
- **Rationale**: un zip sin binarios legacy deja sin cobertura a CentOS 6 y Windows 2008/2012. La
  versión anterior de `_paquete` solo avisaba.

## R7. Opción 2 en el equipo de desarrollo: `make analyze`

- **Decision**: `scripts/analyze.sh` hace lo siguiente:
  1. compila `bin/server-analytic` con la llave pública si existe;
  2. si existe `dist/db/latest.sadb`, lo importa (`db import`, que verifica la firma);
  3. si no es root, avisa en inglés que el análisis será parcial y cómo repetirlo:
     `sudo ./bin/server-analytic scan`;
  4. ejecuta `scan` con las incidencias en vivo;
  5. imprime un resumen en inglés: ruta del reporte y contadores por severidad, leídos de
     `report.json` con un helper mínimo (`go run ./internal/tools/scansummary`).

  Si no hay base, avisa (`No vulnerability database yet: run option 1 first`) y analiza igual
  sin CVE.
- **Rationale**:
  - El zip ya resuelve los servidores (`run.sh`). La opción 2 es para el equipo donde está el
    menú.
  - El resumen va en inglés (FR-013). La salida en vivo del binario sigue en español (FR-014).
  - El helper evita depender de `jq` o `python3` para leer el JSON.
- **Alternatives considered**:
  - Ejecutar `make` con `sudo`: deja archivos de root en `bin/` y `dist/`.
  - Parsear el JSON con `grep`: frágil.

## R8. Idioma y nombres en el zip

- **Decision**:
  - `package/ejecutar.sh` → `package/run.sh`, `package/ejecutar.bat` → `package/run.bat` y
    `package/LEEME.txt` → `package/README.txt`, todos con sus mensajes en inglés.
  - La carpeta de reportes del zip pasa de `reportes/` a `reports/`.
  - `make paquete` queda como alias de `make package` para no romper a quien ya lo use.
- **Rationale**: FR-013. Los mensajes del binario (reportes, en vivo, guía) no cambian (FR-014).

## R9. Interrupción y escritura atómica

- **Decision**:
  - El staging se arma en `dist/server-analytic.tmp/` y el zip en
    `dist/server-analytic-<ver>.zip.tmp`.
  - Solo al final se renombran (`mv`) al nombre definitivo.
  - Un `trap INT TERM` borra los `.tmp`, imprime el resumen parcial (`INTERRUPTED`) y sale con
    código 130.
  - El zip anterior queda intacto hasta el `mv`.
- **Rationale**: es el edge case de Ctrl+C. `mv` dentro del mismo sistema de archivos es atómico.

## R10. Llaves regeneradas

- **Decision**: las llaves solo se crean si **no existe** `keys/sa-db.key` (FR-004). Si existe
  la `.key` pero falta la `.pub`, la etapa falla con instrucciones, sin regenerar nada, porque
  regenerar invalidaría bases ya distribuidas. Cuando se crean llaves nuevas, el resumen agrega
  el aviso de compatibilidad del edge case.
