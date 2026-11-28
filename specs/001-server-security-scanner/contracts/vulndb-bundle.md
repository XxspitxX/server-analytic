# Contract: Paquete de base de vulnerabilidades `.sadb`

**Versión del formato**: `format_version: 1`

## Estructura

Un `.sadb` es un archivo `tar` sin comprimir con esta estructura:

```text
manifest.json            # metadatos (ver abajo), JSON UTF-8
manifest.json.minisig    # firma minisign (ed25519) de manifest.json
vulns.bbolt.zst          # índice bbolt comprimido con zstd
eol.json.zst             # fechas de fin de soporte (endoflife.date)
kev.json.zst             # catálogo CISA KEV
epss.bin.zst             # CVE → probabilidad EPSS (binario compacto)
malware/hashes.bin.zst   # set ordenado de SHA-256 (32 bytes cada uno)
malware/rules.yar.zst    # reglas YARA filtradas a lo que soporta el motor
remediation-overrides.yaml.zst   # (opcional) ajustes de plantillas de remediación
```

## `manifest.json`

```json
{
  "format_version": 1,
  "db_version": "20261119.1",
  "generated_at": "2026-11-19T06:00:00Z",
  "min_tool_version": "1.0.0",
  "sources": [
    { "name": "osv", "url": "https://osv-vulnerabilities.storage.googleapis.com/", "fetched_at": "…", "records": 0, "sha256": "…", "license": "CC-BY-4.0 / per-source" },
    { "name": "cisa-kev", "url": "…", "fetched_at": "…", "records": 0, "sha256": "…", "license": "CC0" }
  ],
  "files": [
    { "path": "vulns.bbolt.zst", "sha256": "…", "size": 0 }
  ],
  "malware": {
    "hash_count": 0,
    "yara_rules_loaded": 0,
    "yara_rules_dropped": 0,
    "sources": ["malwarebazaar", "yara-forge-core", "signature-base"]
  }
}
```

## Índice `vulns.bbolt`

- Bucket `pkg`:
  - clave `<ecosistema>\x00<nombre>`, por ejemplo `Debian:12\x00openssl` o `npm\x00lodash`;
  - valor: la lista de `{ vuln_id, aliases[], ranges[{type, introduced, fixed, last_affected}], severity, cvss{version,score,vector}, fixed_versions[], refs[] }`, codificada con un formato binario compacto (CBOR o JSON comprimido, a decidir en la implementación).
- Bucket `win`: clave `<producto>\x00<build>`; valor: la lista de `{ kb, cves[], fixed_ubr }`.
- Bucket `meta`: estadísticas por ecosistema.

## Reglas de aceptación (`db import` / `db verify`)

El escáner acepta el paquete solo si pasan todas estas verificaciones, en orden:

1. La firma de `manifest.json.minisig` es válida contra la llave pública compilada en el binario.
2. `format_version` está dentro del rango soportado por el binario.
3. La versión del binario es mayor o igual que `min_tool_version`.
4. El `sha256` y el `size` de cada archivo de `files[]` coinciden con lo que hay dentro del tar.
5. La descompresión y la apertura en modo solo lectura de `vulns.bbolt` funcionan.

Si alguna falla, el paquete se rechaza con un mensaje en español que indica qué verificación
falló. La base activa no cambia.

## Activación atómica

1. Se extrae en `<data-dir>/vulndb/.staging-<rand>/`.
2. Se verifica según las reglas de arriba.
3. Se renombra `<data-dir>/vulndb/active` a `previous`.
4. Se renombra el staging a `active`.
5. Se borra `previous` solo en la siguiente importación exitosa, para conservar un rollback manual.

Todas estas escrituras ocurren dentro del data-dir de la herramienta (Principio III).
