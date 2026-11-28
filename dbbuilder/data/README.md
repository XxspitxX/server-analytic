# Datos curados del constructor de la base

Estos archivos los usa solo `server-analytic-db`, en la estación con internet que construye
la base. Los servidores nunca los descargan: les llegan dentro del paquete firmado.

## `malware-families.yaml`

Catálogo de familias de malware comunes en servidores (spec 006, research R2). Cada familia
se vuelca en `malware/families.json` de la base y da su descripción a la ficha del reporte.

### Cómo agregar una familia

1. Agregue una entrada con:
   - `id`: minúsculas, números, `.`, `_` o `-` (`^[a-z0-9][a-z0-9_.-]{0,63}$`), único;
   - `name`: nombre canónico para mostrar;
   - `aliases`: nombres con los que aparece en MalwareBazaar (`signature`) y fragmentos de
     los nombres de reglas YARA, sin distinguir mayúsculas;
   - `type`: `miner`, `webshell`, `backdoor`, `botnet`, `ransomware`, `rootkit`, `stealer`,
     `hacktool` o `test`;
   - `description`, `entry`, `persistence` y `risk`: en español, 600 caracteres como máximo
     cada uno;
   - `refs`: solo URL `https://`. No copie texto de Malpedia (licencia CC BY-SA): enlácelo;
   - `guide` (opcional): `family/<id>`, solo si existe esa guía en
     `internal/remediation/templates/malware-guides.yaml`.
2. **Nunca escriba comandos** en estos textos: se muestran como texto y no se ejecutan
   (constitución III, S4). Los comandos solo viven en las guías embebidas.
3. Abra un PR. `go test ./dbbuilder/...` valida el formato e
   `internal/remediation/coverage_test.go` comprueba que cada `guide` exista.

## `popular-packages/<ecosistema>.txt`

Nombres de paquetes populares (uno por línea, `#` para comentarios). El constructor los usa
para calcular `imitates`: el paquete legítimo que probablemente imita un paquete malicioso
(research R4). La primera línea indica la fuente y la fecha.
