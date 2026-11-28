# Contrato: comandos de la consola

Los mensajes de error de la CLI van en español, como el resto de la CLI. La consola en el
navegador también va en español. La terminal que abre `here` usa inglés en su encabezado,
porque es parte del flujo de corrección (constitución, "Idioma").

## `server-analytic console`

```text
server-analytic console [--port N] [--idle MIN] [--no-browser] [--no-sudo]
                        [--config RUTA] [--config-template]
                        [--output-dir DIR] [--data-dir DIR]
./run.sh console      (Linux/macOS)
run.bat console       (Windows)
```

| Opción | Efecto |
|---|---|
| `--port N` | Puerto de loopback. `0` o ausente = uno libre. Si se fija un puerto y está ocupado, termina con un error. |
| `--idle MIN` | Minutos de inactividad antes de cerrarse, entre 5 y 480. Tiene prioridad sobre el YAML. |
| `--no-browser` | Solo imprime la dirección. |
| `--no-sudo` | No pide `sudo` para el broker. La cobertura queda reducida. |
| `--config RUTA` | Archivo YAML. También se acepta la variable `SA_CONSOLE_CONFIG`. |
| `--config-template` | Imprime la plantilla YAML comentada y sale. No escribe nada. |

**Rechazos** (código 10, sin abrir nada):

| Condición | Mensaje |
|---|---|
| Corre como root o administrador elevado en Linux o macOS | "Ejecute la consola sin sudo: corre como su usuario de escritorio y pedirá sudo solo para leer los reportes." |
| Sin terminal interactiva (stdin o stdout no son TTY) | "La consola solo se inicia desde una terminal interactiva." |
| Existe una política `no-console` | "La consola está deshabilitada por <archivo>." |
| Falta `server-analytic-console` junto al binario | "No se encontró server-analytic-console junto a <exe>." |
| Flavor legacy | "La consola no está disponible en el flavor legacy." |

**Salida al iniciar:**

```text
Consola de análisis: http://127.0.0.1:43817/
Código de emparejamiento: 1234-5678   (escríbalo en la página; vale una sola vez)
O abra esta dirección en este equipo (vale una sola vez): http://127.0.0.1:43817/auth?t=Xb…
Solo atiende desde este equipo. Se cierra con Ctrl+C o tras 30 min sin uso.
Lectura de reportes: con privilegios (sudo)      | sin privilegios: cobertura reducida
IA: llama (qwen3.5-9b) en http://127.0.0.1:8040  | IA: no configurada
```

Si el proveedor es remoto, hay una línea más: "AVISO: los datos de las consultas salen de
este equipo hacia <host>."

**Salida al cerrar:** "Consola cerrada (<motivo>)". El motivo es `Ctrl+C`, `inactividad`,
`la página se cerró` o `el broker terminó`.

**Códigos de salida:**

| Código | Significado |
|---|---|
| 0 | Cierre normal. |
| 10 | Uso o rechazo. |
| 11 | Error en tiempo de ejecución: puerto, broker o navegador. |

## `server-analytic inspect <HUELLA>`

Comprobación en vivo desde la terminal: es la misma lógica de "Comprobar ahora", sin red.
Sirve, por ejemplo, para comprobar con `sudo` cuando la consola corre sin privilegios.

```text
sudo server-analytic inspect <fingerprint> [--report DIR|ID] [--json]
```

- Usa el último reporte, o el que indique `--report`.
- Rechaza la huella si no existe en el reporte, o si el `host_id` del reporte no es el de
  este equipo.
- Imprime en español:
  - el estado del archivo, el dueño y la firma;
  - los procesos con su cadena de padres, sus conexiones y la persistencia;
  - las diferencias con el reporte;
  - lo que no pudo ver;
  - las señales y la sugerencia.

  Con `--json` imprime `inspect.Result` (data-model §6).
- No escribe nada. Registra un `inspect` en el registro de la consola solo si se pidió desde
  la consola.

## Comandos ocultos (no aparecen en `--help`)

### `server-analytic console-broker`

- Solo la lanza `server-analytic-console`.
- Si stdin es una TTY, se niega a correr: debe correr con pipes.
- Atiende el protocolo de contracts/broker-protocol.md hasta EOF.

### `server-analytic here --dir DIR --text-b64 TEXTO_EN_BASE64`

(Research R17: el texto va en base64 para que ninguna terminal ni lanzador lo interprete. No hay
`--text-file` ni archivos temporales.)

Corre dentro de la terminal que abre la consola. Pasos:

1. Valida que `DIR` es absoluta, existe y no tiene caracteres de control.
2. Valida que el texto tiene como máximo 4 KiB y ningún carácter de control salvo tabulador.
3. Imprime:

   ```text
   server-analytic: folder <DIR>
   Suggested command (not run):

       <TEXTO>

   Copy it, check it and run it yourself. Type 'exit' to close.
   ```

4. Cambia a `DIR` y reemplaza el proceso por la shell del operador (`apply.ResolveShell`), sin
   argumentos.

Nunca escribe en la shell. Si la validación falla, sale con código 10 sin abrir la shell.
