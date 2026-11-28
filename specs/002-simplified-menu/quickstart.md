# Quickstart: validar el menú simplificado

Requisitos: estación Linux con Go 1.27, `zip`, internet y, de forma opcional, Docker o Podman.
Contratos: [menu-and-targets.md](contracts/menu-and-targets.md) y
[package-layout.md](contracts/package-layout.md).

## 1. El menú muestra 2 opciones (SC-001, FR-001)

```bash
printf '0\n' | make
```

**Esperado**: aparecen exactamente `1) Build package for servers`, `2) Scan this machine`,
`0) Exit` y la línea `Advanced targets: make help`. Código de salida 0.

## 2. Preparar desde un clon limpio (SC-002, US1-1)

```bash
git clone . /tmp/sa-clean && cd /tmp/sa-clean
printf '1\n\n0\n' | make
```

**Esperado**:

- las 6 etapas terminan en `OK`, `WARN` o `SKIPPED`;
- existen `keys/sa-db.key` y `keys/sa-release.key`;
- se genera `dist/server-analytic-<ver>.zip`;
- no se pidió ninguna entrada aparte de elegir la opción;
- el resumen avisa que se crearon llaves nuevas.

Verificar el contenido:

```bash
cd dist && unzip -q server-analytic-*.zip && cd server-analytic
sha256sum -c SHA256SUMS
ls bin | grep -c legacy      # 5
ls sbom | wc -l              # 15
find . -name '*.key'         # vacío
```

## 3. Segunda corrida más rápida (SC-004, US1-2)

```bash
time make package
```

**Esperado**:

- `Keys` muestra `reused`;
- `Database` muestra `reused (N days old)`;
- `Validate` reutiliza el sello (`tests unchanged`), pero ejecuta `vuln-check` y legacy;
- el tiempo total es menor a la mitad del de la corrida 2.

## 4. Una validación fallida bloquea el zip (SC-003, US1-3)

```bash
cp dist/server-analytic-*.zip /tmp/prev.zip
echo 'package nonet; import _ "net/http"' > internal/cli/zz_seed.go
make package; echo "exit=$?"
rm internal/cli/zz_seed.go
cmp dist/server-analytic-*.zip /tmp/prev.zip && echo "zip unchanged"
```

**Esperado**:

- `[3/6] Validate .... FAILED` con una línea `Action:`;
- `No package was created`;
- `exit=1` y `zip unchanged`.

## 5. Fuentes de la base caídas (US1-4)

```bash
rm dist/db/latest.sadb
DB_SOURCES=kev,epss,eol,osv:NoExiste make package
```

**Esperado**: `Database .... WARN` con la fuente fallida listada, y el zip se genera.

## 6. Ctrl+C (edge case)

Lanzar `make package` e interrumpir con Ctrl+C durante `Build`.

**Esperado**:

- `INTERRUPTED` en el resumen y código 130;
- no queda ningún `*.tmp` en `dist/`;
- el zip anterior sigue intacto.

## 7. Analizar este equipo (SC-005, US2)

```bash
printf '2\n\n0\n' | make           # sin root
sudo ./bin/server-analytic scan    # comparación con root
```

**Esperado**:

- sin root aparece el aviso `Not running as root…`;
- el análisis corre con las incidencias en vivo;
- al final se ve `Scan finished`, los contadores por severidad y la ruta de `report.html`.

## 8. El zip en un servidor sin red (FR-007, SC-007)

```bash
docker run --rm --network none -v "$PWD/dist/server-analytic:/sa" debian:12 sh -c 'cd /sa && ./run.sh'
```

**Esperado**:

- los mensajes de `run.sh` están en inglés;
- se genera `reports/<host>-<fecha>/report.html`;
- la salida en vivo del binario sigue en español (FR-014).

## 9. Los objetivos individuales siguen funcionando (SC-006, US3)

```bash
make help && make test && make lint && make build-all && make paquete -n
```

**Esperado**: todos funcionan como antes, y `paquete` invoca `package`.
