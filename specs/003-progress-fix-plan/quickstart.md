# Quickstart: validar progreso y plan de soluciones

Requisitos: estación Linux con Go 1.27, Docker y el proyecto con `make package` funcionando.
Contratos: [cli-fix.md](contracts/cli-fix.md) y
[report-and-events.md](contracts/report-and-events.md).

## 1. Barra de progreso (US1, SC-001, SC-002)

```bash
make analyze        # en una terminal interactiva
```

**Esperado**:

- antes de 5 s aparece `[█░░…] N%  00:00:0X elapsed · estimating… · <área>`;
- el porcentaje nunca baja;
- desde el 25 % aparece `~Xm left`;
- llega a 100 % al terminar.

Precisión de la estimación (dos corridas: la primera aprende los pesos):

```bash
make analyze ARGS="--live-format ndjson" > /tmp/ev.ndjson
# Comparar cada eta_ms con (ts de scan_finished − ts del evento): desvío ≤ 30 % en ≥ 80 %
```

Sin terminal:

```bash
make analyze ARGS="--plain"
```

**Esperado**: líneas `progreso: N% · …` sin caracteres de barra.

## 2. Progreso de la opción 1 (FR-005)

```bash
make package
```

**Esperado**: la línea de la etapa en curso muestra `running 0m12s` y se actualiza cada segundo.

## 3. Agrupación (US2, SC-003, SC-004)

En un contenedor Debian 12 con un paquete desactualizado con muchas vulnerabilidades y 100
archivos con la firma de prueba EICAR, todos dentro de un mismo paquete instalado (fixture
`testdata/fixplan/`):

```bash
go test -tags integration ./tests/integration -run TestFixPlanGrouping
```

**Esperado**:

- el paquete aparece como 1 solución `upgrade` con `to_version` = la mayor `fixed_version`;
- las 100 alertas aparecen como 1 solución `reinstall` de ese paquete;
- `fixes ≤ 0,3 × findings`.

## 4. Vista interactiva y marcas (US2, FR-013)

```bash
make fix                 # opción 3 del menú
```

**Esperado**:

- la lista está ordenada por severidad, con `[apply]` o `guide only`;
- `d` sobre una solución la marca, y al salir y volver a entrar sigue marcada.

## 5. Botón Fix del HTML (FR-015h)

Abrir `report.html`, pulsar **Fix** en una alerta y pegar.

**Esperado**:

- se copia `sudo ./run.sh fix FIX-XXXXXX` (o la ruta del binario);
- el HTML no hace ninguna petición (DevTools → Network vacío).

## 6. Apply con salvaguardas (US3, SC-007)

En un contenedor Debian con un paquete desactualizado (con red, solo para el gestor de
paquetes):

```bash
go test -tags integration ./tests/integration -run TestApply
```

Casos que cubre:

| Caso | Esperado |
|------|----------|
| Sin TTY | `refused`, sin cambios |
| ID mal escrito | `cancelled`, sin cambios |
| ID correcto | `applied`, verificación OK, `Resolved N of N` y una línea en `actions.ndjson` |
| Paquete con nombre `foo;id` inyectado en el inventario | rechazado por validación, sin ejecutar nada |
| Archivo `no-apply` junto al binario | la tecla `a` muestra `Apply is disabled` |
| Cuarentena | el archivo pasa a `<data-dir>/quarantine/<sha>.bin` con permisos 0400; el original ya no existe |

Repetir el caso "ID correcto" en Rocky 9, Fedora 40, Oracle Linux 8, Alpine 3.20, openSUSE 15, Arch y Amazon Linux 2023. macOS (brew) y Windows (winget) se validan en CI (`ci.yml`, job `apply`). Además: archivo `/etc/server-analytic/no-apply` → deshabilitado; solución que requiere administrador ejecutada sin root → `refused`.

## 7. El análisis sigue siendo de solo lectura (SC-008)

```bash
go test -tags integration ./tests/integration -run TestScanIsReadOnly
go test ./tests/nonet/ -run TestScanDoesNotImportApply
```

**Esperado**: `find / -xdev -newer marcador` (excluyendo los directorios de la herramienta)
devuelve vacío, y el grafo de imports de `scan` no contiene `internal/apply`.

## 8. Recapitulación (US4)

Analizar → aplicar una solución → `make fix`.

**Esperado**: el encabezado muestra `Previous scan: 1 fixes resolved (N findings)`. Una solución
marcada `done` que sigue presente aparece como `marked done but still detected`.

## 9. Legacy

```bash
make validate-legacy
```

En el `report.md` legacy aparece "Plan de soluciones" (sin la vista interactiva).
