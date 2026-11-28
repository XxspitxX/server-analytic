# Implementation Plan: Resolución guiada paso a paso en la terminal

**Branch**: `005-step-by-step-resolve` | **Date**: 2026-11-20 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `/specs/005-step-by-step-resolve/spec.md`

## Summary

Una sesión de terminal por líneas (`Session.RunSteps`, en `internal/apply`) recorre una
solución un paso a la vez. Antes de pedir el ID muestra la lista exacta de pasos (S3).

- **Origen de los pasos**: las acciones tipadas de Apply (pasos `run`) y la guía de la plantilla
  para la familia del host (pasos `manual` e `info`), fusionadas sin duplicar.
- **Opciones por paso**: ejecutar (solo `run`, con confirmación `y` propia), hacerlo yo (abre la
  shell del operador, sin escribir en ella), saltar o detener.
- **Al terminar**: verificación, re-análisis y resumen, igual que Apply.
- **Registro**: el de acciones existente, con `mode: steps`.
- **Inicio**: `fix <ID> --steps`, la tecla `r` en el detalle de `fix` (que también cubre el
  botón "Resolver" y el menú) y `run.sh fix <ID> --steps`.

## Technical Context

**Language/Version**: Go 1.27. El binario legacy no cambia.

**Primary Dependencies**: ninguna nueva.

**Storage**: `<data-dir>/fixes/actions.ndjson` (registro existente, con campos nuevos
retrocompatibles).

**Testing**:
- unitarias con plantillas reales y entrada, executor y shell simulados;
- integración en Debian 12 con `script(1)`;
- regresión de Apply, el enlace y el análisis de solo lectura.

**Target Platform**: donde corre `fix` (Linux, macOS, Windows). Ejecutar pasos sigue limitado a
las familias verificadas; en las demás, todos los pasos son manuales.

**Project Type**: CLI existente.

**Performance Goals**: sin metas nuevas. Los pasos tardan lo que tarde el comando.

**Constraints**:
- Enter nunca confirma;
- los comandos de texto nunca se ejecutan desde la herramienta;
- no se escribe en la shell del operador.

**Scale/Scope**:
- 1 archivo nuevo en `internal/apply` (`steps.go`, más `shell.go` para la shell del operador);
  la CLI lo conecta desde `fix_apply.go` (regla `tests/nonet/apply_imports_test.go`);
- 1 paquete nuevo y chico, `internal/termio` (lector de líneas compartido; no ejecuta comandos ni
  escribe archivos);
- cambios en `fixui` (tecla `r`, `Mode`), `fix.go` (`--steps` y la pausa `--wait` con el lector
  compartido), `log.go` (campos nuevos), `run.sh`/`README.txt`, documentación y pruebas.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.* (Constitución v2.2.1)

| Principio | Cumple | Cómo |
|-----------|--------|------|
| I. Cero red | ✅ | Sin conexiones propias. El gestor de paquetes lo pide el operador al confirmar un paso |
| III. Apply S1-S10 | ✅ | S1: TTY obligatoria (sin TTY, `--steps` sale con 10). S2: una solución por sesión. S3: lista exacta de pasos (`Steps (N):`), después el ID escrito (en `--steps` y en la tecla `r`), y `y` por paso. S4 y S5: solo `argv` de acciones tipadas validadas. S6: un fallo detiene la sesión. S7: verificación y re-análisis al final. S8: registro por sesión con cada paso. S9: advertencias de impacto antes del paso; la cuarentena no borra. S10: deshabilitado → todos manuales |
| III. Modo paso a paso | ✅ | Confirmación propia por paso, distinta de Enter. Los comandos de texto de la guía nunca se ejecutan. La shell del operador se abre sin argumentos ni entrada inyectada. Paso "hecho a mano" registrado. Un fallo espera la decisión del operador |
| IV. Resolución guiada paso a paso | ✅ | Paso X de N, qué hace, por qué y el comando. Opciones ejecutar / hacerlo yo / saltar / detener. Verificación y re-análisis al final. Tres puntos de inicio: menú, `fix` y enlace "Resolver" |
| VII. Seguridad | ✅ | El código que ejecuta y abre la shell vive en `internal/apply` (ya auditado y aislado). Pruebas de "nunca se ejecuta un manual" y de "nada se escribe en la shell" |
| VIII / Idioma (2.2.1) | ✅ | Etiquetas, opciones, prompts y mensajes del flujo en inglés (aclaración 2.2.1); título, riesgo y descripciones de los pasos en español (plantillas) |
| Legacy | ✅ | Sin sesión interactiva |

**Resultado**: pasa, sin violaciones.

**Re-check post-diseño**: pasa.

- La fusión de pasos (R2) solo **oculta** pasos de guía equivalentes: nunca convierte un texto
  de guía en ejecutable.
- **Re-check post-análisis** (`/speckit-analyze`):
  - vista previa antes del ID en los dos caminos de inicio (S3);
  - lectura de una línea por prompt, sin lector en segundo plano, para que la shell del
    operador reciba sus teclas;
  - regla de fusión sin Apply;
  - idioma según la 2.2.1.

## Project Structure

### Documentation (this feature)

```text
specs/005-step-by-step-resolve/
├── plan.md · research.md · data-model.md · quickstart.md
├── contracts/cli-steps.md
├── checklists/requirements.md
└── tasks.md            # /speckit-tasks
```

### Source Code (repository root)

```text
internal/apply/steps.go           # NUEVO: BuildSteps (fusión), StepsPreview, RunSteps (diálogo)
internal/apply/steps_test.go      # NUEVO
internal/apply/shell.go           # NUEVO: resolución y lanzamiento de la shell del operador (R4)
internal/apply/shell_test.go      # NUEVO
internal/termio/lines.go          # NUEVO: lector de líneas compartido (sin lectura adelantada, a lo sumo una lectura pendiente; lo usan la sesión y la pausa de --wait)
internal/termio/lines_test.go     # NUEVO
internal/apply/log.go             # Attempt.Mode; StepResult.Kind/Status/Description/Command
internal/apply/apply.go           # exponer stepsFor/verify/rescan para la sesión
internal/ui/fixui/fixui.go        # tecla r → Steps (N) + confirmación → ApplyRequest{Mode:"steps"}; Applier.StepsPreview
internal/cli/fix.go               # flag --steps
internal/cli/fix_apply.go         # run(req) despacha Mode "steps" → Session.RunSteps (única puerta a apply)
package/run.sh, package/README.txt
tests/integration/steps_test.go   # NUEVO: TestStepByStep
docs/USO.md, docs/ARQUITECTURA.md
```

**Structure Decision**: la sesión vive en `internal/apply` porque ejecuta pasos y abre la shell
(constitución III, "Modo paso a paso"). La CLI solo la conecta, desde `fix_apply.go`, que sigue
siendo el único archivo de `cli` que importa `apply`.

## Complexity Tracking

Sin violaciones.
