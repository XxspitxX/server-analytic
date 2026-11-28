# Contract: sesión "resolve step by step"

## Inicio

| Forma | Efecto |
|-------|--------|
| `server-analytic fix <FIX-ID> --steps` | Inicia la sesión directamente (pide el ID escrito) |
| `fix` → detalle → `r` | `Resolve FIX-XXXXXX step by step` → `Steps (N):` con la lista exacta → `Type FIX-XXXXXX to start…` (en la vista) → la sesión corre al cerrar la vista, vuelve a mostrar `Steps (N):` y no repite la pregunta del ID |
| Botón "Resolver" (enlace) | Abre `fix <ID> --wait`; en el detalle, `r` inicia la sesión |
| `sudo ./run.sh fix <FIX-ID> --steps` | Igual en el servidor |
| Menú `3) Fix problems on this machine` | Abre `fix`; desde el detalle, `r` |

La ayuda del detalle de `fix` pasa a:
`esc back · ↑/↓ scroll · e covered findings · a apply · r resolve step by step · d done · s skip · c copy · q quit`
(se agrega `r` a la ayuda existente; sin Applier no se ofrece).

## Pantalla de la sesión

```text
Resolve FIX-3A9C1E · Actualizar openssl a 3.0.15 · 41 findings
Risk: El paquete openssl 3.0.2 tiene vulnerabilidades conocidas…
Running steps from the tool: enabled (as root)

Steps (4):
  1. run     $ /usr/bin/apt-get update
  2. run     $ /usr/bin/apt-get install -y --only-upgrade openssl
  3. manual  $ sudo needrestart -r l || sudo systemctl daemon-reexec
  4. info    Programe una ventana de mantenimiento si el paquete es crítico.

Type FIX-3A9C1E to start (anything else cancels): FIX-3A9C1E

── Step 1 of 4 · run ───────────────────────────────
Actualizar el índice de paquetes.
  $ /usr/bin/apt-get update
[r] run  [m] do it myself  [s] skip  [q] stop > r
Run this step? type y to confirm: y
…salida en vivo…
✓ Step 1 done

── Step 2 of 4 · run ───────────────────────────────
Actualizar openssl a la versión corregida (3.0.15).
  $ /usr/bin/apt-get install -y --only-upgrade openssl
[r] run  [m] do it myself  [s] skip  [q] stop > m
── Your shell ── run the command below, then type `exit` to come back (runs as root):
  $ /usr/bin/apt-get install -y --only-upgrade openssl
root@srv:~# …
Did you complete this step? [y] yes  [n] no, back to the step  [s] skip > y
✓ Step 2 done manually

── Step 3 of 4 · manual ────────────────────────────
Reiniciar los servicios que usan la librería.
  $ sudo needrestart -r l || sudo systemctl daemon-reexec
(previous session: skipped)
[m] do it myself  [s] skip  [q] stop > s
– Step 3 skipped

── Step 4 of 4 · info ──────────────────────────────
Programe una ventana de mantenimiento si el paquete es crítico.
[c] continue  [q] stop > c

Verification: passed (openssl 3.0.15 installed)
Re-scanning os_packages… done
Resolved 41 of 41 findings.
Summary: 1 run · 1 done manually · 1 skipped · 1 info
Logged to <data-dir>/fixes/actions.ndjson
```

- **Vista previa (S3)**: `Steps (N):` lista todos los pasos con su tipo y su comando (o la
  descripción, en los `info`) **antes** de la confirmación escrita, en los dos caminos de inicio.
- **Idioma** (constitución 2.2.1): etiquetas, opciones, prompts y mensajes del flujo en inglés.
  El título, el riesgo y las descripciones de los pasos salen de las plantillas, en español.
- **Cuarentena**: su paso `run` se hace dentro de la herramienta, sin comando de shell. Se muestra
  sin `$`: `1. run     move to quarantine: /tmp/eicar.com`.
- **Advertencias de impacto**: se muestran también cuando Apply está deshabilitado, en el paso
  manual equivalente.
- **`--wait`** (terminal del enlace "Resolver"): si la sesión se interrumpe, un solo Enter cierra
  la terminal.
- Cualquier otra tecla, incluido Enter, repite el prompt del paso.
- Paso ejecutable fallido: `✗ Step 1 failed (exit 100)`, las últimas 20 líneas y
  `[r] retry  [m] do it myself  [s] skip  [q] stop >`.
- `q`: `Stopped at step N. Nothing else was run.`, y luego el resumen. No hay verificación ni
  re-análisis.
- Sin Apply o sin privilegios: `Running steps from the tool is disabled: <reason>. You can still
  do every step yourself.`
  - Los pasos de paquete pasan a `manual` con el comando real, y la guía no los repite.
  - En la cuarentena no hay paso de acción: queda el paso `mv` de la guía, como `manual`.

## Códigos de salida de `fix <ID> --steps`

| Código | Significado |
|--------|-------------|
| 0 | `completed` con todos los hallazgos resueltos |
| 1 | `completed` con hallazgos pendientes |
| 2 | Un paso falló y el operador detuvo la sesión |
| 3 | `cancelled` (ID incorrecto) o `stopped` |
| 10 | Uso inválido, sin análisis, solución inexistente o sin terminal interactiva |
| 130 | `interrupted` |
