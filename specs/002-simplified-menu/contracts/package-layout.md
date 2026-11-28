# Contract: Contenido del zip y scripts de ejecución

## Estructura

```text
server-analytic/
├── run.sh                 # Linux / macOS: sudo ./run.sh
├── run.bat                # Windows: run as Administrator (CRLF)
├── README.txt             # Instrucciones en inglés (CRLF)
├── SHA256SUMS             # sha256 de bin/*, base/*, sbom/*
├── SHA256SUMS.minisig     # Firma con keys/sa-release.key
├── release.pub            # Llave pública de release (auditoría)
├── bin/
│   ├── server-analytic_<os>_<arch>[.exe]          # 10 binarios main
│   └── server-analytic-legacy_<os>_<arch>[.exe]   # 5 binarios legacy (obligatorios)
├── base/
│   └── latest.sadb        # Base firmada con keys/sa-db.key
└── sbom/
    └── <binario>.cdx.json # Un SBOM CycloneDX por binario
```

No contiene ninguna llave privada. El paquete se rechaza (la etapa `zip` queda en `FAILED`) si
aparece algún `*.key` en el staging.

## `run.sh` / `run.bat`

Mantienen la lógica actual de `ejecutar.sh` y `ejecutar.bat`:

- detección del sistema operativo y la arquitectura;
- binario legacy en sistemas antiguos;
- carpeta alternativa si la del zip no es escribible.

Cambian solo el idioma y la carpeta de reportes:

| Situación | Mensaje |
|-----------|---------|
| Inicio | `server-analytic: scanning this machine (read-only, no network).` |
| Sistema antiguo | `Old system detected: using the legacy binary (reduced coverage).` |
| Sin root/admin | `Not running as root/Administrator: some checks will be skipped. For a full scan: sudo ./run.sh` |
| Carpeta no escribible | `This folder is not writable: reports will be saved to <ruta>.` |
| Sin binario | `No binary for <os>/<arch> in this package.` (código 11) |
| SO no soportado | `Unsupported system: <uname>` (código 10) |
| Fin | `Done. Report: reports/<host>-<date>/report.html` |

Los reportes se escriben en `reports/` (antes `reportes/`). El código de salida es el del
análisis (0-4).
