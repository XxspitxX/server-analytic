# Quickstart y escenarios de validación

**Feature**: `001-server-security-scanner`

Esta guía sirve para comprobar de punta a punta que la funcionalidad cumple la spec. Los
contratos detallados están en [contracts/](./contracts/) y el modelo en
[data-model.md](./data-model.md).

## Prerrequisitos

**Estación de desarrollo:**

| Herramienta | Versión | Uso |
|-------------|---------|-----|
| Go | 1.27.x | Compilar el flavor main |
| Go | 1.20.14 (opcional, como `GO_LEGACY`) | Compilar el flavor legacy |
| GNU Make y un shell POSIX | | Menú |
| Docker o Podman | | `make test-integration` |
| `strace` y `unshare` | Linux | `make verify-nonet` |
| `golangci-lint`, `staticcheck`, `govulncheck`, GoReleaser, minisign | | Validación y release |

La estación que se usó para escribir este plan **todavía no tiene Go instalado**. Hay que
instalarlo antes de `/speckit-implement`.

**Servidor que se analiza:** nada. Solo hay que copiar el binario y el archivo `.sadb`.

## 0. Preparación (una sola vez)

```bash
make help                          # lista de objetivos
server-analytic-db keygen --out keys/sa-db      # par de llaves para firmar la base
export SA_DB_PUBKEY=$(cat keys/sa-db.pub) SA_DB_KEY=keys/sa-db.key
make build                         # bin/server-analytic + bin/server-analytic-db
make db-build                      # dist/db/latest.sadb (requiere internet; solo en la estación)
```

**Resultado esperado**: `bin/server-analytic --version` muestra la versión, `flavor main` y "base:
no cargada". `server-analytic-db inspect dist/db/latest.sadb` lista las fuentes con sus conteos y
el número de reglas YARA cargadas y descartadas.

## 1. Validación de calidad (US3)

```bash
make            # abrir menú → opción 9 (Validación completa)
# o, de forma no interactiva:
make validate
```

**Resultado esperado**: `test`, `lint`, `vuln-check` y `verify-nonet` pasan, y el código de salida
es 0. En `verify-nonet`, el grafo de imports de `cmd/server-analytic` no contiene `net/http` ni
`crypto/tls`, y `strace` reporta 0 llamadas `connect`, `bind` y `listen` a sockets de red
(SC-003).

## 2. Build multiplataforma (US3, FR-034)

```bash
make build-all build-legacy
ls dist/bin/ && (cd dist/bin && sha256sum -c SHA256SUMS)
```

**Resultado esperado**: 10 binarios main y 5 legacy, con todas las sumas verificadas `OK`. Ver la
matriz en [contracts/makefile.md](./contracts/makefile.md).

## 3. Análisis de un servidor con problemas sembrados (US1, SC-004)

Para este escenario, `make test-integration` levanta un contenedor y siembra en él:

1. un paquete con un CVE conocido, por ejemplo instalando una versión antigua fijada de `openssl`
   o de `sudo`;
2. `nc -lk 0.0.0.0 4444` corriendo desde `/tmp/.x/nc-copy` (binario sin paquete, en una ruta
   temporal);
3. un archivo SUID inusual en `/usr/local/bin/helper`;
4. el archivo de prueba EICAR en `/var/www/html/eicar.com`;
5. una línea `PermitRootLogin yes` en `sshd_config`;
6. un archivo `.env` con `AWS_SECRET_ACCESS_KEY=…` en `/home/app`.

```bash
server-analytic db import latest.sadb
sudo server-analytic scan
```

**Resultado esperado**:

- **En vivo** (SC-002a): la primera línea de progreso aparece en menos de 10 s. Las incidencias de
  severidad Media o superior aparecen mientras el análisis sigue, y el panel de áreas se actualiza
  al menos cada 5 s.
- Aparecen los hallazgos para los 6 problemas sembrados, con su severidad y su evidencia, tal como
  se definen en [data-model.md](./data-model.md#evidencia-por-dominio).
- El hallazgo del secreto muestra la ruta, el tipo, el prefijo de 4 caracteres y la longitud. El
  valor no aparece en `report.json`, `report.html` ni `findings.ndjson`.
- Los archivos `report.json` y `findings.ndjson` validan contra sus esquemas, y tienen permisos
  `-rw-------`.
- El código de salida coincide con la severidad máxima (3 o 4).
- La duración es de menos de 10 minutos (SC-002).

## 4. Interrupción (edge case)

```bash
sudo server-analytic scan & sleep 20; kill -INT $!
```

**Resultado esperado**: `findings.ndjson` contiene todos los hallazgos que ya se habían mostrado.
`report.json` existe con `status: "interrupted"` y lista las áreas sin terminar. No quedan
archivos temporales fuera del `output-dir`.

## 5. Sin privilegios y modo genérico (FR-005a, FR-006)

```bash
server-analytic scan                       # como usuario normal
# En un contenedor de distribución desconocida (os-release modificado):
server-analytic doctor && server-analytic scan
```

**Resultado esperado**:

- Como usuario normal, `privilege: "limited"` y `skipped_for_privilege` no está vacío.
- En la distribución desconocida, `distro_family: "generic"`, y los dominios que dependen de la
  distribución aparecen con `limited_by: ["generic_mode"]`.
- En ningún caso el análisis se aborta.

## 6. Remediación guiada y diff (US2, SC-005)

```bash
server-analytic guide            # recorrer el plan; verificar orden P1→P4
# aplicar a mano la remediación de "PermitRootLogin yes" y reiniciar sshd
sudo server-analytic scan
server-analytic diff
```

**Resultado esperado**:

- En el modo guiado, los pasos usan el gestor de la distribución detectada: en Debian `apt-get`,
  en Rocky `dnf`.
- `diff` muestra `resueltos: 1` para el control de SSH, mientras los demás siguen como
  `pendientes`.
- El test `TestRemediationCoverage` confirma que todas las reglas de severidad Media o superior
  tienen una variante para cada familia soportada.

## 7. Consolidación de flota (US4, SC-008)

```bash
make test-integration TARGET=fleet     # genera reportes en 9 distros + 1 corrupto
server-analytic fleet ./fleet-input --output ./fleet-out
# prueba de volumen:
go test ./internal/fleet -run TestFleet200Reports -bench .
```

**Resultado esperado**: `fleet.html` contiene el ranking de hosts y el top de vulnerabilidades, y
el reporte corrupto aparece en `rejected` con su motivo. Con 200 reportes sintéticos, la
consolidación tarda menos de 2 minutos.

## 8. Base de vulnerabilidades offline (US5)

```bash
server-analytic db verify latest.sadb        # OK
cp latest.sadb tampered.sadb && printf 'x' >> tampered.sadb
server-analytic db import tampered.sadb      # rechazo, código 13
server-analytic db status                    # sigue la base anterior
# base con más de 7 días (fixture con generated_at antiguo):
server-analytic scan --domains patch_level
```

**Resultado esperado**: el paquete alterado se rechaza con un mensaje en español y la base activa
no cambia. Con la base antigua, aparece la advertencia "base desactualizada (N días)" en vivo, en
el resumen y en `report.json` (`vulndb.stale: true`).

## 9. Matriz de plataformas (SC-007)

La CI corre los pasos 3 y 5 en:

- runners de Linux (amd64 y arm64), Windows Server 2022 y macOS 14;
- contenedores de Debian 12, Ubuntu 24.04, Rocky 9, AlmaLinux 8, openSUSE Leap 15, Alpine 3.20,
  Amazon Linux 2023, Arch y una distribución genérica;
- linux/386 y linux/arm bajo emulación QEMU;
- binarios legacy en VMs de CentOS 6 y Windows Server 2012 R2 (pipeline manual o nocturno).
