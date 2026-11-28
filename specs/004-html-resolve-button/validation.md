# Validación: botón "Resolver" en el reporte HTML

**Fecha**: 2026-11-20 · **Estación**: Ubuntu 26.04 amd64, Go 1.27.4, Docker 29.7.2 ·
**Constitución**: v2.1.1

## Escenarios de quickstart.md

| § | Escenario | Resultado | Evidencia |
|---|-----------|-----------|-----------|
| 1 | Validación del enlace (FR-010) | ✅ PASA | `TestParseLink`: solo `server-analytic://fix/FIX-XXXXXX?host=<64 hex>`, con o sin `/` antes de `?`. Se rechazan 21 variantes: otros esquemas, `$(id)`, `;`, espacios, `%0a`, `%20`, ID en minúsculas o de otro largo, host corto o en mayúsculas, `&x=1`, `#a`, sin host y más de 200 caracteres |
| 2 | Registro y baja exacta (US1b) | ✅ PASA | `register_test.go` (8 casos): sin `mimeapps.list` → al quitar queda el `HOME` vacío; con `mimeapps.list` previo → idéntico byte a byte; sin sección ni salto final → idéntico; con otra aplicación previa → se restaura su línea; dos registros → sin duplicar; cita del `Exec` (`"`, `$`, `` ` ``, `\`, `%%`) y rechazo de saltos de línea. Binario real con `HOME` temporal: crea 2 archivos y la baja los quita |
| 3 | De punta a punta sin GUI (US1, US2) | ✅ PASA | `TestResolveLink` en Debian 12 (usuario `tester` con `sudo`, terminal simulada con `script(1)`): mismo host e ID incorrecto → `cancelled`; otro host → `This report belongs to another machine… On that server run: sudo ./run.sh fix …`, sin intento registrado; mismo host y confirmado → cuarentena, `Resolved 1 of 1 findings`; enlace malformado → código 10, sin terminal, línea en `link.log`; `--unregister-link` → archivos quitados |
| 4 | El análisis no registra nada | ✅ PASA | `TestScanDoesNotImportDesktop`: solo `internal/cli/fix_link.go` importa `internal/desktop`; ningún paquete del análisis (ni `apply`) depende de él; `desktop` no importa código de red |
| 5 | Clic en el navegador real | ⏸ PENDIENTE DEL RESPONSABLE | Registrar el enlace modifica la configuración del escritorio del usuario: la constitución (III) exige que lo haga el operador con un comando explícito. Pasos abajo |

### Escenario 5: pasos para el responsable (escritorio de la estación)

```bash
cd ~/server-analytic
make analyze                                   # reporte nuevo con botones Resolver
bin/server-analytic fix --register-link        # SIN sudo
xdg-mime query default x-scheme-handler/server-analytic   # → server-analytic-fix.desktop
xdg-open "$(ls -t server-analytic-out/*/report.html | head -1)"
```

En el navegador, pulsar **Resolver** en una solución.

**Esperado**:

- el navegador pide permiso para abrir `server-analytic://`;
- se abre una terminal y `sudo` pide la contraseña;
- aparece la vista de esa solución;
- con `a` se ven los comandos, y escribiendo el ID se aplica;
- al final: `Press Enter to close`.

Para quitarlo: `bin/server-analytic fix --unregister-link`.

## Calidad

- `make lint LINT_STRICT=1`: **0 issues**. Excepciones nuevas justificadas:
  - outfscheck permite `internal/desktop`;
  - `#nosec G204` al lanzar la terminal (argv con ruta absoluta);
  - `#nosec G703` en rutas del propio usuario (`XDG_RUNTIME_DIR`, caché).
- `go test ./...` en verde. Compila también para Windows y macOS (stubs).
- Sin regresiones: `TestApply` (Debian), `TestScanIsReadOnly` y `TestFixPlanGrouping` pasan.

## Correcciones durante la implementación

- **La terminal moría al terminar el proceso que la lanzaba** (se vio con `su` en la prueba).
  `OpenTerminal` ahora la abre en una sesión propia (`setsid`) y sin heredar la entrada y la
  salida.
- **Pruebas con terminal simulada**: hay que escribir después de las ventanas de 5 s del
  `init()` de Bubble Tea (una para `--link-session` y otra para el `fix` que se re-ejecuta con
  `sudo`). En terminales reales no se nota.
- **El host llegaba vacío por la cita de `su -c`** en la prueba (era un error de la prueba; el
  rechazo era correcto).
