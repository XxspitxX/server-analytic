# Validación 005

## T001: base (2026-11-20)

- `go test ./...`: pasa, sin fallos previos.
- `golangci-lint run ./...`: 0 issues.
- outfscheck se ejecuta con `go run ./internal/tools/outfscheck/cmd/outfscheck ./...` (`make lint`).

## T037: análisis estático

- `go vet ./...` y `go vet -tags integration ./tests/integration/`: sin errores.
- `go run ./internal/tools/outfscheck/cmd/outfscheck ./...`: sin hallazgos.
- `staticcheck ./...` y `golangci-lint run ./...`: 0 issues. Un `#nosec` nuevo, justificado:
  `internal/apply/shell.go` (G204: ruta de `ResolveShell`, sin argumentos); y G304 en lecturas
  propias (`/etc/shells`, el registro de acciones).
- `internal/termio` y `internal/apply/shell.go` no escriben archivos (solo `os.Open` de lectura).

## T038: cumplimiento de la constitución v2.2.1

| Regla | Evidencia |
|-------|-----------|
| I. Cero red | Sin conexiones propias; el gestor de paquetes corre solo cuando el operador confirma un paso `run` (`steps.go`, `runStep`) |
| III S1 terminal interactiva | `RunSteps` rechaza sin TTY con código 10 (`steps.go:372`; `TestStepSession/sin_TTY_se_rechaza`) |
| III S2 una solución a la vez | Una solución por sesión; no hay modo en bloque |
| III S3 vista previa + ID escrito | `Steps (N):` antes de `Type FIX-… to start` en `--steps` (`steps.go:409`; `TestStepSession/vista_previa…`) y en la tecla `r` (`TestResolveStepsKey`) |
| III S4/S5 solo acciones tipadas, sin inyección | Los `run` salen de `Session.steps` (paquete validado contra el inventario, ruta de cuarentena validada); los textos de guía nunca tienen `Argv` (`TestBuildSteps/e`, `/d2`) |
| III S6 se detiene ante un error | Un paso fallido no avanza solo; ofrece retry / m / s / q (`TestStepSessionFailure`) |
| III S7 verificación y re-análisis | `finishFix` al completar (`TestStepSession/recorrido…`, `TestStepByStep`) |
| III S8 registro | Una línea `mode: "steps"` por sesión, con cada paso decidido; también cancelada, detenida, interrumpida y rechazada (`TestStepSession`, `TestStepSessionInterrupt`) |
| III S9 reversible / impacto | Cuarentena mueve, no borra; `impactWarnings` también en pasos manuales sin Apply (`TestBuildSteps/f_y_g`) |
| III S10 desactivable | Sin Apply, todos los pasos son "do it myself" (`TestBuildSteps/d`) |
| III Modo paso a paso: confirmación propia, distinta de Enter | `Run this step? type y to confirm:`; Enter repite el prompt (`TestStepSession/recorrido…`) |
| III Modo paso a paso: la guía nunca se ejecuta | Solo `KindRun` llama al executor (`TestBuildSteps/e`; `r` en un paso manual se rechaza en `TestStepSession`) |
| III Modo paso a paso: shell del operador sin inyección | `RealShell.command`: ruta sola, terminal heredada (`TestRealShellCommand`); sin lectura pendiente ni adelantada mientras corre (`TestNoPendingReadDuringChild`, `TestStepSessionShell`, `TestReadLineNoReadAhead`) |
| III Modo paso a paso: "hecho a mano" registrado | `status: done_manually` (`TestStepSession`, `TestStepByStep`) |
| IV Resolución guiada paso a paso | Step X of N, qué hace, nota, comando; opciones run / do it myself / skip / stop; verificación y re-análisis; inicio desde `fix --steps`, la tecla `r` (menú 3 y enlace "Resolver") |
| Idioma (2.2.1) | Etiquetas, opciones, prompts y mensajes del flujo en inglés; título, riesgo y descripciones de pasos en español (plantillas) |
| Legacy | Sin cambios: el binario legacy no tiene `fix` interactivo |

## T033: punta a punta (`TestStepByStep`, Debian 12)

- Pasa (160 s). Caso detenido: `q` en el primer paso → código 3, EICAR presente, registro
  `mode: steps`, `outcome: stopped`, sin pasos. Caso completo: info → `c`, chmod → `m` + `exit`
  en `/bin/sh` + `y`, cuarentena → `r` + `y`, grep/lsof → `s` → `Steps (4):`, la shell se abrió,
  `Resolved 1 of 1 findings`, `Summary: 1 run · 1 done manually · 1 skipped · 1 info`, EICAR en
  cuarentena, registro `info:done,manual:done_manually,run:done,manual:skipped`.
- Hallazgo al probar: el `init` de Bubble Tea/termenv (se ejecuta en cualquier comando del
  binario) consulta el color de fondo y lee la entrada hasta 5 s por byte. Una terminal real
  responde enseguida; `script(1)` no, así que la prueba espera 7 s antes de la primera
  respuesta, igual que `TestApply`.

## T034: regresión

`go test -tags integration ./tests/integration -run 'TestApply$|TestResolveLink$|TestScanIsReadOnly$|TestSeededScan$|TestFixPlanGrouping$|TestInterrupt$'`:
pasa (733 s). TestApply en las 8 familias; TestResolveLink con la comprobación nueva
`VIEW-HAS-STEPS`; TestSeededScan en 11 distros. `go test ./...`: pasa.

## Revisión de código (`/code-review`) y correcciones

| Hallazgo | Corrección | Prueba |
|----------|------------|--------|
| `r` + respuesta distinta de `y` dejaba el paso como fallido (`[r] retry`, código 2) | `runStep` distingue "no confirmado" de "falló" | `TestDeclinedConfirmationIsNotAFailure` |
| Reintentar una cuarentena que falló a mitad nunca podía terminar | `runQuarantine` salta las rutas ya movidas en ese intento | `TestQuarantineRetryAfterPartialFailure` |
| Ctrl+C dentro de la shell del operador podía cancelar la sesión y matar la shell (Windows) | Mientras la shell está abierta, la CLI no convierte SIGINT en cancelación (`Config.ShellActive`) | `TestShellActiveAroundShell` |
| macOS sin admin: `sudo brew …` (Homebrew no corre como root) | `needsSudo` es falso en darwin y windows | `TestBuildStepsReviewCases` |
| Preexistente: Ctrl+C mataba apt/dnf con SIGKILL | `RealExecutor`: primero una interrupción y `WaitDelay` de 30 s antes de matar | `TestApply` (8 familias) |
| Paquete que es el propio gestor (`apt`): la guía repetía el paso | El paquete solo cuenta después del verbo del gestor | `TestBuildStepsReviewCases` |
| La salida del paso fallido se repetía sin aviso | Se muestra como resumen bajo `Last lines of the output:` | `TestStepSessionFailure` |
| Advertencia de impacto en un paso informativo cuando no hay pasos de la acción | Va al paso de la guía que instala el paquete | `TestBuildStepsReviewCases` |
| `--wait` imprimía dos veces el error | Se imprime antes de la pausa y se devuelve solo el código | `TestFixWaitAfterInterruptNeedsOneEnter` |

Después de las correcciones: `go test ./...`, vet, outfscheck, staticcheck y golangci-lint
pasan (0 issues); `TestStepByStep`, `TestApply` (debian, rocky, alpine), `TestResolveLink` y
`TestInterrupt` pasan con el código final.

## T039: paquete

- `make package`: OK (keys y base reutilizadas, validación, 10 binarios main + 5 legacy, firma,
  zip de 124 MB). Los binarios del zip incluyen las correcciones de la revisión; las 31 sumas de
  `SHA256SUMS` verifican.
- `run.sh`, `run.bat` y `README.txt` del zip documentan `--steps`.
- En un contenedor Debian 12 con el zip: `./run.sh` analiza (código 4, hallazgos críticos);
  `./run.sh fix FIX-070192 --steps` muestra `Steps (N):`, pide el ID y `q` termina con
  "Stopped at step 1. Nothing else was run." y código 3; sin ID, código 10.
- Nota: la etapa de validación de este `make package` corrió las pruebas de integración con el
  código anterior a la revisión (empezó antes); se repitieron después con el código final
  (arriba).
