# Implementation Plan: Botón "Resolver" en el reporte HTML

**Branch**: `004-html-resolve-button` | **Date**: 2026-11-20 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `/specs/004-html-resolve-button/spec.md`

## Summary

El botón **Fix** del `report.html` pasa a llamarse **Resolver**. En Linux con escritorio:

- copia el comando como respaldo;
- abre el enlace propio `server-analytic://fix/<FIX-ID>?host=<host_id>`.

El escritorio entrega ese enlace a la herramienta, que valida su forma exacta y abre una
terminal. Dentro de la terminal compara el host, evita ventanas duplicadas y ejecuta
`fix <FIX-ID> --wait` (con `sudo` si hace falta). Se ve la misma vista y la misma confirmación
de Apply que ya existen.

El enlace se registra y se quita con `fix --register-link` / `--unregister-link`: escribe un
`.desktop` y una línea en `mimeapps.list` del usuario, y la baja deshace exactamente eso.

## Technical Context

**Language/Version**: Go 1.27. El binario legacy no cambia: sigue sin enlace ni Apply.

**Primary Dependencies**: ninguna nueva. Escritura de archivos XDG propia (sin `xdg-mime`).

**Storage**:
- `~/.local/share/applications/server-analytic-fix.desktop`;
- una línea en `~/.config/mimeapps.list`;
- `~/.local/share/server-analytic/link-registration.json`;
- `~/.cache/server-analytic/link.log`.

Todo con `outfs`, con raíces limitadas a esos directorios.

**Testing**:
- unitarias (`internal/desktop`): enlaces maliciosos, cita del `Exec`, alta y baja byte a byte,
  terminal, host y candado;
- integración sin GUI en un contenedor, con `SA_TERMINAL` simulada por `script(1)`;
- grafo de imports;
- prueba manual en la estación con navegador.

**Target Platform**: Linux con escritorio XDG (GNOME, KDE, XFCE…). En macOS, Windows y equipos
sin escritorio, el botón solo copia (FR-008).

**Project Type**: CLI existente (single project).

**Performance Goals**: del clic a la vista de la solución en menos de 5 s (SC-001), sin contar
la contraseña de `sudo`.

**Constraints**:
- sin puertos ni servicios;
- HTML estático;
- ningún clic aplica nada;
- registro explícito y reversible;
- `--register-link` se niega como root.

**Scale/Scope**:
- 1 paquete nuevo (`internal/desktop`) y 1 archivo de CLI (`internal/cli/fix_link.go`);
- cambios en la plantilla HTML, `run.sh`, outfscheck, documentación y pruebas.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.* (Constitución v2.1.1)

| Principio | Cumple | Cómo |
|-----------|--------|------|
| I. Cero red / HTML estático | ✅ | Sin puertos ni servicios. El botón copia y abre el enlace con la forma exacta `server-analytic://fix/<FIX-ID>?host=<host_id>`, validada con regex antes de abrir nada. El ID y el host se pasan como argv separados, nunca en una línea de shell. Host distinto: se niega y muestra el comando para el equipo correcto |
| III. Solo lectura / Apply | ✅ | El enlace solo abre la vista. Apply sigue con S1-S10: TTY en la terminal abierta, confirmación escrita, `sudo` pedido en la misma terminal. El análisis no registra nada |
| III. Integraciones de escritorio | ✅ | Solo con `fix --register-link`, explícito; solo para el usuario actual (se niega como root); lista los archivos que crea; `--unregister-link` deshace exactamente eso, incluida la línea previa de otra aplicación |
| VII. Seguridad de la herramienta | ✅ | Paquete aislado `internal/desktop`, con una excepción explícita en outfscheck y una prueba de imports. Entradas maliciosas probadas. Sin dependencias nuevas |
| VIII. Menú make | ✅ | Sin cambios en el menú. Se documenta `fix --register-link` en `make help` / USO |
| Idioma | ✅ | Mensajes de terminal y del paquete en inglés (flujo `fix`); texto del HTML en español |
| Legacy | ✅ | Sin enlace ni Apply; su reporte no tiene `data-fix-link` |

**Resultado**: pasa. La forma del enlace con `host` se ajustó en la constitución 2.1.1, por
decisión del responsable.

**Re-check post-diseño**: pasa. Riesgo vigilado: una página web maliciosa puede pedir el enlace
con una forma válida. Como mucho abre una terminal con una vista que nadie confirma (y el
candado evita ventanas repetidas de la misma solución). Queda documentado.

## Project Structure

### Documentation (this feature)

```text
specs/004-html-resolve-button/
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/cli-link.md
├── checklists/requirements.md
└── tasks.md            # /speckit-tasks
```

### Source Code (repository root)

```text
internal/desktop/                  # NUEVO: ParseLink, Register/Unregister (XDG), OpenTerminal, Lock
  desktop_linux.go / desktop_other.go
internal/cli/fix_link.go           # NUEVO: --register-link, --unregister-link, --from-link, --link-session, --wait
internal/cli/fix.go                # flags y --wait
internal/report/templates/report.html.tmpl   # botón "Resolver" con data-fix-link
internal/report/html.go            # helper fixLink(fix, report)
internal/tools/outfscheck/analyzer.go         # permitido internal/desktop (III, Integraciones de escritorio)
package/run.sh, package/README.txt # run.sh fix --register-link / --unregister-link (sin sudo)
tests/nonet/apply_imports_test.go  # + TestScanDoesNotImportDesktop
tests/integration/resolve_link_test.go        # NUEVO: extremo a extremo sin GUI
docs/USO.md, docs/ARQUITECTURA.md
```

**Structure Decision**: igual que Apply. El único código que toca la configuración del
escritorio queda aislado en `internal/desktop`, invocado solo desde `internal/cli/fix_link.go`.

## Complexity Tracking

Sin violaciones.
