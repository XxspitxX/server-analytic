# Quickstart: validar la consola de análisis (spec 008)

## Requisitos

- Linux con escritorio y navegador. macOS y Windows se validan a mano en §7.
- Go 1.27 en el PATH.
- `make build` genera `bin/server-analytic` y `bin/server-analytic-console`.
- Un reporte reciente: `sudo bin/server-analytic scan --output-dir out --data-dir data`.
- Para la IA, opcional: un servidor compatible con OpenAI en `127.0.0.1`, por ejemplo vLLM.

## 1. Pruebas automáticas

```bash
make lint
go test ./...                                  # unidades: console, broker, inspect, marks, redact, desktop, ai
go test ./tests/nonet/ -run 'Imports|Console'  # el escáner sigue sin net/http; la consola solo usa loopback
go test ./tests/integration/ -run Console      # contenedor: front sin root, broker con sudo, marcas y scan
go test ./tests/schema/                        # reporte 1.4.0
```

**Esperado:** todo PASS. En particular:

- `TestNoNetworkImports` no cambia y pasa.
- `TestConsoleAuth` cubre: sin cookie, token reusado, `Host` y `Origin` ajenos, y POST sin
  CSRF. Todas las peticiones se rechazan y ninguna devuelve datos (SC-007).
- `TestNoUnsafeDOM`: ningún JS embebido usa `innerHTML` ni `eval`.
- `TestRedactBeforeAI` (SC-009) y `TestPromptInjectionHasNoEffect` (SC-010).
- `TestSignalsTable` (SC-004).
- `TestMarksExpireOnHashChange` (SC-012).

## 2. Inicio y seguridad (historia 1, salvaguardas)

```bash
bin/server-analytic console --output-dir out --data-dir data
```

1. `sudo` pide la contraseña en la terminal. Se abre el navegador **sin token**, en la página
   de emparejamiento. Escribir el código de 8 dígitos que imprimió la terminal: aparece el
   resumen del último reporte.
2. Abrir la URL `…/auth?t=…` impresa en otra pestaña: debe decir "Enlace vencido", porque el
   código y el token valen para una sola sesión. Cinco códigos incorrectos cierran la consola.
3. `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:<port>/api/reports` debe devolver
   401.
4. `curl -H 'Host: evil.example' http://127.0.0.1:<port>/` debe devolver 421.
5. `ss -ltnp | grep server-analytic-console`: escucha solo en `127.0.0.1`.
6. `ps -o user,cmd -C server-analytic-console` muestra el usuario de escritorio, nunca root.
7. Ctrl+C en la terminal: "Consola cerrada (Ctrl+C)" y ningún proceso `console-broker` vivo.
8. `sudo touch /etc/server-analytic/no-console`, volver a iniciar: rechazada con el mensaje de
   la política. Después borrar el archivo.

## 3. Explorar (historia 1)

Abrir un reporte con más de 1 000 hallazgos.

1. Filtrar: área = malware, severidad ≥ Alta, ruta contiene `/home`. La tabla, los contadores y
   las gráficas coinciden.
2. Pulsar la barra "Alta" de la gráfica de severidad: aparece el chip del filtro. Quitarlo con
   la ×.
3. Exportar a CSV: el archivo tiene exactamente las filas filtradas, y una celda que empezaba
   por `=` aparece como `'=`.
4. Recargar la página: los filtros siguen ahí.
5. "Comparar" con el reporte anterior del mismo equipo: aparecen los hallazgos nuevos,
   resueltos y persistentes, y la gráfica de evolución.
6. Con un reporte sintético de 50 000 hallazgos (`go test ./internal/console -run
   TestBigIndex -args -write /tmp/big`), cada filtro responde en menos de 3 s (SC-001).

## 4. ¿Es malware de verdad? (historia 2)

Preparar el escenario:

```bash
sudo cp /usr/bin/ls /tmp/xmrig-test   # archivo sin dueño en /tmp (heurística)
/tmp/xmrig-test -R / >/dev/null &      # proceso real corriendo desde /tmp
sudo bin/server-analytic scan --output-dir out --data-dir data
```

1. En la consola, abrir el hallazgo de `/tmp/xmrig-test` y pulsar "Comprobar ahora". En menos
   de 10 s (SC-003) debe mostrar:
   - el PID real;
   - la cadena de padres (`bash` → `xmrig-test`);
   - el usuario;
   - la señal "se ejecuta desde una carpeta temporal";
   - la señal "sin dueño";
   - la sugerencia "Confirmado" o "Sin decidir".
2. Abrir un hallazgo heurístico dentro de un paquete del SO, sin modificar: sugerencia
   "Probable falso positivo", con la señal "Pertenece a <paquete> y no está modificado".
3. Marcarlo como "Falso positivo" con un motivo. El estado cambia en la tabla.
   `sudo cat data/console/actions.ndjson | tail -1` muestra el evento `mark`.
4. `sudo bin/server-analytic scan …` otra vez: el hallazgo sale en Info con "Falso positivo
   (marcado por el operador)" y no está en `fix`.
5. Cambiar un byte del archivo marcado, en un entorno de prueba, y volver a analizar: vuelve
   con su severidad y con "el archivo cambió desde que se marcó" (SC-012).
6. Iniciar con `--no-sudo` y comprobar un proceso de root: la ficha dice qué no pudo ver, por
   falta de privilegios.

Al terminar: `kill %1; sudo rm /tmp/xmrig-test`.

## 5. Actuar en la máquina (historia 3)

1. En un hallazgo de dependencia Python dentro de un venv, pulsar "Abrir carpeta": se abre el
   explorador en esa carpeta.
2. Pulsar "Abrir terminal aquí": se abre la terminal en esa carpeta con "Suggested command (not
   run):" y el comando. No se ejecuta nada.
3. En una solución del plan, pulsar "Resolver paso a paso": se abre la terminal con la sesión
   guiada, que pide `sudo`.
4. Cargar en la vista de flota un reporte de otro equipo: los botones locales no están
   disponibles, y "Copiar comando" sí.
5. Un hallazgo con una ruta que ya no existe: se ofrece la carpeta existente más cercana.

## 6. IA (historia 4)

```bash
bin/server-analytic console --config-template > ~/.config/server-analytic/console.yaml
# editar: ai.provider: local, base-url de su vLLM
bin/server-analytic console --output-dir out --data-dir data
```

1. La terminal y la página muestran el proveedor, el modelo y si el servidor responde.
2. En el hallazgo de `/tmp/xmrig-test`, preguntar "¿es un falso positivo?". La respuesta cita
   la evidencia. "Datos enviados" muestra el JSON exacto, sin secretos (comprobar con un
   hallazgo de secreto expuesto).
3. Si la respuesta trae un comando, aparece con "sugerido por la IA, no verificado" y solo se
   puede copiar.
4. Cambiar `base-url` a un host público sin `allow-remote`: la consola no lo usa y explica por
   qué. Con `allow-remote: true` aparece el aviso permanente de que los datos salen del
   equipo.
5. Detener el servidor de IA y preguntar: error claro. El resto de la consola sigue
   funcionando.
6. Dejar `ai.provider: ""`: el chat no aparece.

## 7. Validación manual en macOS y Windows (pendiente, como en la spec 007)

- **macOS:**
  - "Abrir carpeta" (`open -R`);
  - "Abrir terminal aquí" (Terminal.app con el archivo `.command`);
  - firma (`codesign`) en "Comprobar ahora".
- **Windows:**
  - la consola corre sin elevar;
  - "Abrir carpeta" (`explorer /select`);
  - "Abrir terminal aquí" (Windows Terminal o `conhost` con la shell en la carpeta);
  - firma Authenticode.

## 8. Puertas de la constitución

- **Red.** `tests/nonet` PASS: el análisis sin red, y la consola solo con loopback y el
  proveedor configurado.
- **Solo lectura.** Un análisis completo sigue sin cambiar el sistema (pruebas actuales). La
  consola solo escribe en `data/marks` y `data/console`.
- **Revisión de código.** Revisar las 10 salvaguardas de la consola y las reglas de "IA
  opcional".
