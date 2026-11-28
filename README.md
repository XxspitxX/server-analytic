# server-analytic

Analizador local de seguridad para servidores, escrito en Go. **Se ejecuta en cada servidor**,
en **solo lectura** y **el análisis no hace ninguna conexión de red**: no hace falta compartir
llaves SSH ni abrir accesos remotos. Opcionalmente, una **consola de análisis local** (solo en
127.0.0.1, con IA opcional) ayuda a explorar y comprobar los hallazgos en el propio equipo.

```text
[CRÍTICA] parches      Sistema fuera de soporte: CentOS Linux 7 (fin de soporte 2024-06-30)
[ALTA]    puertos      Puerto de riesgo expuesto (Redis): redis-server en 0.0.0.0:6379/tcp
[ALTA]    paquetes     openssl 3.0.11-1~deb12u2 vulnerable: DSA-5532-1 (CVE-2023-5363)
──────────────────────────────────────────────────────────────────────────────
✓ parches  ✓ cuentas  ⟳ paquetes 812/1430  · malware  · hardening …
Críticas 1 · Altas 2 · Medias 5 · Bajas 14 · Info 31   ⏱ 00:01:42
```

## Qué revisa

| Área | Contenido |
|------|-----------|
| Paquetes del SO | CVE en paquetes dpkg, rpm, apk y pacman, con base offline (OSV, avisos de Amazon, Oracle y Arch, MSRC), KEV y EPSS |
| Dependencias de aplicaciones | npm, PyPI, Maven, Go, RubyGems, Packagist, NuGet y crates.io, con SBOM en CycloneDX |
| Puertos | Servicios expuestos a la red, con proceso dueño, versión y CVE de esa versión, y estado del firewall; prioridad por exposición real |
| Procesos | Binarios en rutas temporales o borrados, imitación de procesos del sistema, IOC y conexiones anómalas |
| Malware | Hashes conocidos, reglas YARA (en Go puro) y heurísticas de webshell, shell inversa y minería |
| Persistencia | systemd, cron, ld.so.preload, módulos de kernel, tareas programadas, Run keys y launchd |
| Cuentas | UID 0, contraseñas vacías, **hashes de credenciales por defecto conocidos** (comparación exacta, sin crackear), sudo NOPASSWD, llaves SSH débiles y cuenta de invitado |
| Configuración | 87 reglas propias estilo CIS nivel 1 para Linux, Windows y macOS, más **TLS/certificados** (vencidos, cifrado/clave débil), **servidor web** (directivas inseguras) y **contenedores** (Dockerfile/compose) |
| Aplicaciones web/CMS | WordPress/Drupal desactualizados detectados por sus archivos de versión, cruzados con la base offline |
| Archivos | SUID/SGID inusuales, archivos modificables por cualquiera y secretos expuestos (siempre redactados) |
| Caminos de ataque | Correlación por reglas deterministas (sin IA): combina hallazgos que forman un riesgo encadenado y lo pone primero |
| Parches | Sistema fuera de soporte (Crítico), reinicio pendiente y KB de Windows faltantes |

> Todo el análisis es de **solo lectura, offline y sin IA**: corre completo en servidores sin vLLM ni
> IA local. Nunca abre puertos, se conecta a servicios ni prueba credenciales.
>
> Cada incidente trae un **nivel de confianza** honesto (confirmado / probable / sospechoso / no
> verificable) y la **evidencia** que lo respalda (hash de malware, YARA, versión en rango, aviso,
> KEV). Las vulnerabilidades se verifican contra el **rango afectado real** del componente; si no hay
> una **corrección publicada** o la base no trae el dato, se dice con honestidad ("sin corrección" o
> "no se pudo determinar") en vez de recomendar un fix que no funciona.

Cada hallazgo trae el riesgo, los **pasos de corrección para su distribución** y cómo verificar
la corrección. El modo `guide` recorre el plan priorizado y `fleet` consolida los reportes de
toda la flota sin red. `server-analytic console` abre la consola de análisis: filtros, gráficas,
comprobación en vivo de procesos reales, marcas de falso positivo, abrir la carpeta o la terminal
del hallazgo e IA opcional (vLLM u otro servidor compatible con OpenAI, configurado en YAML).

## Inicio rápido

```bash
make            # menú: 1) Build package for servers · 2) Scan this machine
```

- **Opción 1** (`make package`): llaves, base, validaciones, binarios y firma en un solo paso.
  Genera `dist/server-analytic-<versión>.zip`.
- **En cada servidor**: descomprimir el zip y ejecutar `sudo ./run.sh` (Windows: `run.bat` como
  administrador).
- **Opción 2** (`make analyze`): analiza el equipo donde está el repositorio.
- `make help` lista los objetivos avanzados (`build`, `test`, `lint`, `scan`, `fleet`…).

### Re-análisis incremental (`scan --update`)

Para ir resolviendo hallazgos y re-analizar sin crear una carpeta nueva por corrida:

```bash
server-analytic scan --update      # actualiza el proyecto de este equipo en su carpeta estable
```

`--update` escribe el proyecto del equipo en `server-analytic-out/<hostname>/` y lo actualiza en su
lugar. Cada corrida reclasifica cada hallazgo como **nuevo**, **sigue abierto**, **resuelto**,
**regresó** (estuvo resuelto y volvió) o **sin verificar** (no se pudo re-comprobar), registra un
punto de progreso (abiertos/resueltos/nuevos/regresados) y deja en el plan solo lo que sigue
abierto más las regresiones. El análisis sigue siendo local, de solo lectura y sin red; si el
re-análisis se interrumpe, el proyecto anterior queda intacto. Si la carpeta pertenece a otro
equipo, se niega a sobrescribirla (código de salida 14).

Plataformas: Linux (cualquier distribución, amd64, arm64, 386, armv6/v7), Windows 10 / Server
2016 o superior, macOS 13 o superior y ChromeOS (entorno Linux).

## Verificar un paquete

Dentro de la carpeta del zip:

```bash
sha256sum -c SHA256SUMS
minisign -Vm SHA256SUMS -p release.pub
```

## Documentación

- [Guía de uso](docs/USO.md)
- [Arquitectura y garantías](docs/ARQUITECTURA.md)
- [Cómo agregar reglas](docs/AGREGAR-REGLAS.md)
- Especificación, plan y contratos: [`specs/001-server-security-scanner/`](specs/001-server-security-scanner/) y [`specs/002-simplified-menu/`](specs/002-simplified-menu/)
- Constitución del proyecto: [`.specify/memory/constitution.md`](.specify/memory/constitution.md)
