# Feature Specification: Comandos de solución coherentes con el sistema y con el origen del hallazgo

**Feature Branch**: `007-coherent-fix-commands`

**Created**: 2026-11-24

**Status**: Draft

**Input**: User description: "Afinar los comandos de solución que se entregan para cada
resultado: que cada comando sea coherente con el sistema operativo y con dónde se encontró el
problema, y que la solución realmente lo resuelva. […] Seguir usando Go (no cambiar de
lenguaje)."

## Contexto

El análisis encuentra bien **qué** está vulnerable y **dónde**. Lo que falla es la guía: hoy los
pasos se arman con una plantilla por lenguaje ("entre a la carpeta y actualice la
dependencia"), sin mirar dónde se encontró la dependencia ni en qué sistema. En el último
reporte de la máquina de desarrollo (2026-11-24, 754 soluciones) eso produce:

| Dónde se encontró | Soluciones | Qué dice hoy | Por qué no sirve |
|---|---|---|---|
| Programa ya compilado (por ejemplo la CLI de GitKraken, binarios de `dist/`) | 185 | entrar a la carpeta del programa y actualizar la dependencia con la herramienta del lenguaje | ahí no hay código: el comando falla, y el operador no puede recompilar un programa de terceros |
| Paquete Python instalado en un entorno (`site-packages`) | 81 | entrar a la carpeta de metadatos del paquete e instalar con `pip` | puede usar otro intérprete y actualizar un entorno distinto; el hallazgo sigue |
| Archivo de dependencias de un proyecto (`requirements.txt`, lockfiles de npm, Ruby, PHP, Rust) | ~280 | instalar la versión nueva | no cambia el archivo: la próxima instalación o despliegue vuelve a la versión vulnerable |
| Código fuente de una instalación del propio lenguaje (por ejemplo un SDK de Go antiguo) | 15 | actualizar la dependencia dentro del SDK | no corresponde: hay que actualizar o borrar esa instalación |
| Archivos de prueba (`testdata/`) | 17 | se tratan como reales | ensucian el plan con algo que no está en producción |

Además, el título de una solución puede decir una versión y su paso otra (título: actualizar
a `0.58.1-0.20261009…`; paso: `v0.52.0`), y los comandos no siempre corresponden al sistema
(intérprete, rutas, `sudo`).

**Decisión del responsable (2026-11-24)**: se sigue con la herramienta actual (un binario por
plataforma, sin dependencias en el servidor). No se cambia de lenguaje: se corrige cómo se
arman la guía, los comandos y la verificación.

## Clarifications

### Session 2026-11-24

- Q: ¿Qué hacer con los hallazgos en archivos de prueba (`testdata/`, `fixtures/`)? → A: se
  informan como "archivo de prueba", con severidad Info y fuera del plan priorizado; siguen
  visibles, con la severidad original como referencia (mismo criterio que la spec 006 con
  EICAR).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Programas compilados: decir qué aplicación actualizar (Priority: P1)

El operador ve que un programa ya compilado trae una dependencia vulnerable. La solución le
dice qué es ese programa (de qué paquete del sistema, de qué aplicación o de qué proyecto
viene) y cómo actualizarlo **en ese sistema**: con el gestor de paquetes si el programa es de
un paquete del sistema o de un gestor de aplicaciones (snap, flatpak, Homebrew, winget),
actualizando o reinstalando la aplicación del proveedor, o recompilando si el código fuente de
ese programa está en el equipo. Nunca le pide ejecutar herramientas de desarrollo en la carpeta
del programa.

**Why this priority**: es el caso más numeroso (185 de 754) y hoy el comando siempre falla.

**Independent Test**: analizar un equipo con un programa compilado de un paquete del sistema,
uno de un gestor de aplicaciones, uno de un proveedor sin paquete y uno con su código fuente en
el equipo; cada solución indica la acción correcta y, al seguirla, el hallazgo desaparece al
volver a analizar.

**Acceptance Scenarios**:

1. **Given** un programa compilado que pertenece a un paquete del sistema (Debian/Ubuntu,
   RHEL/Fedora, SUSE, Alpine, Arch), **When** se genera la solución, **Then** el paso es
   actualizar ese paquete con el gestor de esa distribución, con la versión mínima corregida si
   la base la conoce, y la verificación consulta la versión instalada del paquete.
2. **Given** un programa compilado de un gestor de aplicaciones (snap, flatpak, Homebrew,
   winget), **When** se genera la solución, **Then** el paso usa el comando de actualización
   de ese gestor para esa aplicación.
3. **Given** un programa compilado sin dueño conocido (por ejemplo una CLI instalada por su
   propia aplicación en la carpeta del usuario), **When** se genera la solución, **Then** la
   guía nombra la carpeta y el programa, indica "actualice o reinstale la aplicación que lo
   instaló, o bórrelo si no lo usa", no incluye ningún comando de compilación y explica que el
   arreglo depende del proveedor.
4. **Given** un programa compilado cuyo código fuente está en el equipo (mismo módulo o
   proyecto encontrado en el análisis), **When** se genera la solución, **Then** la guía dice
   actualizar la dependencia **en esa carpeta de código** y recompilar el programa, nombrando
   ambas rutas.
5. **Given** que la vulnerabilidad está en la biblioteca estándar del lenguaje con que se
   compiló el programa, **When** se genera la solución, **Then** se aplica la misma regla de
   dueño (actualizar el paquete o la aplicación, o recompilar con la versión corregida del
   lenguaje si el código está en el equipo).

---

### User Story 2 - Paquetes instalados en un entorno: usar el intérprete de ese entorno (Priority: P1)

El operador ve que un paquete instalado en un entorno de un lenguaje (entorno virtual, versión
de pyenv, entorno de conda, `node_modules` global, Python del sistema) es vulnerable. La
solución actualiza el paquete **en ese mismo entorno**, usando el intérprete o la herramienta de
ese entorno con su ruta completa y la sintaxis del sistema operativo. Si el entorno es del
sistema (lo administra el gestor de paquetes de la distribución), la solución usa el gestor de
paquetes y no instala encima con la herramienta del lenguaje.

**Why this priority**: 81 casos, y hoy el comando puede actualizar otro entorno y dejar el
hallazgo igual.

**Independent Test**: analizar un equipo con el mismo paquete vulnerable en un entorno
virtual, en una versión instalada por un gestor de versiones y en el Python del sistema; cada
solución usa el intérprete correcto y, al ejecutarla, solo ese entorno queda corregido.

**Acceptance Scenarios**:

1. **Given** un paquete Python vulnerable dentro de un entorno virtual en Linux o macOS,
   **When** se genera la solución, **Then** el comando usa `<entorno>/bin/python -m pip install
   --upgrade '<paquete>>=<versión>'` con la ruta completa del entorno, sin `cd` a la carpeta de
   metadatos y sin `sudo` si el entorno es del usuario.
2. **Given** el mismo caso en Windows, **When** se genera la solución, **Then** el comando usa
   `<entorno>\Scripts\python.exe -m pip install --upgrade "<paquete>>=<versión>"` con comillas
   válidas para PowerShell.
3. **Given** un paquete del Python del sistema que pertenece a un paquete de la distribución,
   **When** se genera la solución, **Then** el paso actualiza ese paquete de la distribución
   (con `sudo` si hace falta) y advierte que no se debe usar `pip` sobre el Python del sistema.
4. **Given** un paquete en un entorno de conda, **When** se genera la solución, **Then** el
   comando usa el intérprete o el gestor de ese entorno.
5. **Given** cualquiera de estos casos, **When** termina la solución, **Then** la verificación
   consulta la versión instalada **con el mismo intérprete** y debe mostrar la versión
   corregida o posterior.

---

### User Story 3 - Archivos de dependencias de un proyecto: que la corrección quede escrita (Priority: P2)

El operador ve que un proyecto declara una dependencia vulnerable en su archivo de
dependencias. La solución deja la versión corregida **escrita en el archivo** (manifiesto y
lockfile) para que la próxima instalación o despliegue no vuelva atrás. Usa la herramienta del
proyecto que actualiza el archivo cuando existe; si no existe (por ejemplo `requirements.txt`),
indica la línea exacta que hay que cambiar y cómo reinstalar con el intérprete del proyecto.
Distingue si la dependencia es directa o transitiva: una transitiva no se agrega como directa;
se indica qué paquete la trae o el mecanismo de forzado de versión del ecosistema.

**Why this priority**: cerca de 280 casos. Hoy la corrección no queda escrita y el hallazgo
vuelve.

**Independent Test**: para cada ecosistema soportado, un proyecto de prueba con una
dependencia vulnerable directa y otra transitiva; al seguir la guía, el archivo queda con la
versión corregida y el nuevo análisis no repite los hallazgos.

**Acceptance Scenarios**:

1. **Given** un `requirements.txt` con `pillow==12.3.0`, **When** se genera la solución,
   **Then** la guía indica reemplazar esa línea por la versión corregida (mostrando la línea
   actual y la nueva) y reinstalar con el intérprete del proyecto si se encuentra uno, o con el
   del sistema operativo detectado.
2. **Given** un lockfile de npm, Yarn, pnpm, Composer, Bundler, Cargo, Poetry o Go con la
   dependencia **directa**, **When** se genera la solución, **Then** el comando es el de esa
   herramienta que actualiza manifiesto y lockfile a la versión corregida, ejecutado en la
   carpeta del proyecto.
3. **Given** la dependencia vulnerable es **transitiva**, **When** se genera la solución,
   **Then** la guía no la agrega como dependencia directa: nombra el paquete que la trae si el
   lockfile lo dice y muestra el mecanismo de forzado de versión de ese ecosistema (por ejemplo
   `overrides`, `resolutions`, `replace`).
4. **Given** cualquiera de estos casos, **When** termina la solución, **Then** la verificación
   comprueba la versión resuelta en el archivo del proyecto.

---

### User Story 4 - Una sola versión y comandos del sistema correcto en toda la solución (Priority: P2)

El operador lee una solución y todo coincide: el título, los pasos, el comando y la
verificación usan la **misma versión** (la mínima que corrige todos los hallazgos agrupados), y
todos los comandos corresponden al sistema operativo y a la distribución del reporte. Si esa
versión mínima es una versión de desarrollo (pseudo-versión, prerelease), la solución lo dice
claramente y, si la base conoce una versión publicada que también corrige, recomienda esa.

**Why this priority**: una solución contradictoria hace dudar al operador de todo el plan.

**Independent Test**: un reporte con soluciones agrupadas de varias vulnerabilidades con
versiones corregidas distintas, en Linux (varias distribuciones), macOS y Windows; ninguna
solución tiene dos versiones distintas ni comandos de otro sistema.

**Acceptance Scenarios**:

1. **Given** una solución que agrupa vulnerabilidades corregidas en `0.52.0` y en una versión
   posterior, **When** se muestra, **Then** el título, los pasos, el comando y la verificación
   usan la versión posterior.
2. **Given** que la versión mínima es una versión de desarrollo, **When** se muestra, **Then**
   la solución la marca como "versión de desarrollo" y recomienda la primera versión publicada
   que la incluye si la base la conoce.
3. **Given** un reporte de Windows, **When** se muestran los comandos, **Then** usan rutas,
   comillas e intérpretes de Windows (PowerShell), nunca `sudo`, `/bin/` ni comillas simples.
4. **Given** un reporte de macOS, **When** se muestran los comandos, **Then** usan las
   herramientas de macOS (Homebrew sin `sudo`) y nunca un gestor de paquetes de Linux.
5. **Given** un reporte de Linux, **When** se muestran los comandos, **Then** el gestor de
   paquetes es el de la distribución detectada, y `sudo` aparece solo cuando el paso modifica
   algo del sistema (no en entornos ni proyectos del usuario).

---

### User Story 5 - La solución es una solución: verificación que lo prueba (Priority: P2)

El operador termina los pasos y la herramienta le demuestra que el problema desapareció. Cada
solución trae una verificación concreta (comando o procedimiento) que, ejecutada en el mismo
sistema, muestra la versión corregida o la ausencia del componente. En la sesión paso a paso y
en Apply, la verificación y el nuevo análisis de lo afectado dicen claramente "resuelto" o "no
resuelto" y por qué.

**Why this priority**: sin verificación, el operador no sabe si la guía funcionó.

**Independent Test**: en entornos de prueba por sistema y por origen, ejecutar los pasos de la
guía y luego la verificación; la verificación pasa y el nuevo análisis no repite el hallazgo.

**Acceptance Scenarios**:

1. **Given** cualquier solución del plan, **When** se muestra, **Then** incluye una
   verificación ejecutable en ese sistema o, si no la hay, un procedimiento manual concreto.
2. **Given** que el operador siguió los pasos, **When** se ejecuta la verificación, **Then**
   muestra la versión corregida o posterior, o la ausencia del componente.
3. **Given** que el operador ejecutó un paso que no corrigió el problema (por ejemplo actualizó
   otro entorno), **When** se vuelve a analizar, **Then** la solución dice "no resuelto" y
   repite la ubicación exacta que sigue vulnerable.

---

### Edge Cases

- Un programa compilado que aparece en varias copias (por ejemplo varias versiones de la misma
  CLI en carpetas distintas): cada copia es parte de la misma solución si el dueño es el mismo;
  la guía dice que actualizar la aplicación las reemplaza y sugiere borrar las versiones viejas
  que queden.
- Binarios que son artefactos de compilación del propio proyecto analizado (por ejemplo
  `dist/`): se tratan como "programa con código en el equipo" y la guía dice actualizar el
  código y volver a compilar.
- Entorno virtual cuyo intérprete ya no existe (entorno roto o movido): la guía lo dice y
  propone recrear el entorno desde el archivo de dependencias del proyecto, sin inventar una
  ruta de intérprete.
- Paquete instalado sin entorno identificable (carpeta suelta de paquetes): guía sin comando
  ejecutable, con la carpeta y la explicación.
- Proyecto con varios archivos de dependencias (manifiesto y lockfile, o varios lockfiles): una
  sola solución por proyecto y dependencia, con el comando de la herramienta que corresponde al
  lockfile presente.
- Nombre de paquete o versión que no pasa la validación de argumentos seguros: el paso sale
  sin comando, como hoy (salvaguarda S5).
- Ruta con espacios o caracteres especiales: los comandos citan las rutas de forma válida para
  la shell del sistema (sh en Linux/macOS, PowerShell en Windows).
- Dependencia sin versión corregida conocida: la solución lo dice y propone mitigación o
  retirada, sin inventar una versión.
- Carpeta de prueba que en realidad se despliega (por ejemplo un proyecto que sirve desde
  `fixtures/`): el hallazgo sigue visible como "archivo de prueba" con su severidad original
  como referencia y la nota de FR-009.
- Reporte legacy (sistemas antiguos): fuera de alcance. El binario legacy no analiza
  dependencias de aplicaciones, así que no produce estas soluciones (análisis I1).

## Requirements *(mandatory)*

### Functional Requirements

**Origen del hallazgo**

- **FR-001**: Cada dependencia vulnerable DEBE clasificarse según dónde se encontró: programa
  compilado, paquete instalado en un entorno, archivo de dependencias de un proyecto, código
  de una instalación del propio lenguaje, o archivo de prueba. La clasificación DEBE quedar en
  el reporte y verse en la solución.
- **FR-002**: Para programas compilados y paquetes instalados, la herramienta DEBE identificar
  el dueño cuando sea posible sin red: paquete del sistema, gestor de aplicaciones (snap,
  flatpak, Homebrew, winget), proyecto con código en el equipo, o "proveedor desconocido".
- **FR-003**: Para paquetes instalados en un entorno, la herramienta DEBE identificar el
  intérprete o la herramienta de ese entorno (ruta completa) y si el entorno es del sistema o
  del usuario.

**Comandos por origen**

- **FR-004**: Un programa compilado NUNCA DEBE recibir comandos de herramientas de desarrollo
  ejecutados en la carpeta del programa. DEBE recibir: actualizar el paquete del sistema o del
  gestor de aplicaciones, actualizar/reinstalar/borrar la aplicación del proveedor, o
  actualizar el código y recompilar cuando el código está en el equipo (nombrando su carpeta).
- **FR-005**: Un paquete instalado en un entorno DEBE actualizarse con el intérprete o la
  herramienta de ese entorno, invocados con su ruta completa. Si el entorno es del sistema,
  DEBE usarse el gestor de paquetes de la distribución y advertir que no se instale encima con
  la herramienta del lenguaje.
- **FR-006**: Una dependencia en un archivo de proyecto DEBE corregirse de forma que la nueva
  versión quede escrita en el manifiesto y el lockfile: con la herramienta del ecosistema que
  los actualiza cuando existe, o con la línea exacta a cambiar y el comando de reinstalación
  cuando no.
- **FR-007**: Una dependencia transitiva NO DEBE agregarse como directa. La guía DEBE nombrar
  el paquete que la trae cuando el lockfile lo indica y mostrar el mecanismo de forzado de
  versión del ecosistema.
- **FR-008**: Un hallazgo en el código de una instalación del propio lenguaje DEBE guiar a
  actualizar o borrar esa instalación, nombrando su carpeta.
- **FR-009**: Los hallazgos en archivos de prueba (`testdata/`, `fixtures/` y carpetas de
  prueba equivalentes) DEBEN informarse como "archivo de prueba", con severidad Info (se
  conserva la severidad original como referencia) y fuera del plan priorizado. Siguen visibles
  en el reporte, con una nota: si esa carpeta se usa en producción, hay que tratarlo como un
  hallazgo real.

**Coherencia con el sistema**

- **FR-010**: Todos los comandos de una solución DEBEN corresponder al sistema operativo y a la
  distribución del reporte: gestor de paquetes de la distribución en Linux, herramientas de
  macOS en macOS, PowerShell con rutas y comillas de Windows en Windows.
- **FR-011**: `sudo` (o la elevación equivalente) DEBE aparecer solo en pasos que modifican el
  sistema (paquetes del sistema, rutas del sistema). NUNCA en entornos, proyectos o carpetas
  del usuario, ni en Homebrew, ni en Windows.
- **FR-012**: Las rutas en los comandos DEBEN ir citadas de forma válida para la shell del
  sistema. Nombres y versiones siguen pasando la validación de argumentos seguros (S5): si no
  la pasan, el paso sale sin comando.

**Una versión por solución**

- **FR-013**: Título, pasos, comando y verificación de una solución DEBEN usar la misma
  versión: la mínima que corrige todos los hallazgos agrupados (Principio IV).
- **FR-014**: Si esa versión es de desarrollo (pseudo-versión o prerelease), la solución DEBE
  marcarla como tal y recomendar la primera versión publicada que la incluye si la base la
  conoce.

**Verificación**

- **FR-015**: Cada solución DEBE incluir una verificación ejecutable en el mismo sistema que
  compruebe la versión corregida o la ausencia del componente, usando el mismo intérprete,
  gestor o archivo que el paso de corrección. Si no es posible, DEBE incluir un procedimiento
  manual concreto.
- **FR-016**: La sesión paso a paso, Apply y el nuevo análisis DEBEN informar "resuelto" o "no
  resuelto" por solución, y en "no resuelto" repetir las ubicaciones que siguen vulnerables.

**Alcance y salvaguardas**

- **FR-017**: El cambio NO DEBE alterar qué se detecta ni la severidad de los hallazgos de
  producción (la única excepción son los archivos de prueba, FR-009). Solo cambia la clasificación por origen, la guía, los comandos y la verificación.
- **FR-018**: Qué soluciones puede aplicar la herramienta (Apply) no cambia con esta spec. Las
  nuevas guías de dependencias siguen siendo "solo guía", y sus comandos nunca los ejecuta la
  herramienta (Principio III, S1–S10).
- **FR-019**: El análisis sigue sin red y en solo lectura. La identificación del dueño y del
  intérprete usa solo lo que ya está en el equipo.
- **FR-020**: Las guías y los títulos siguen en español; los comandos no se traducen.

### Key Entities

- **Origen de la dependencia**: dónde se encontró (programa compilado, paquete instalado,
  archivo de proyecto, instalación del lenguaje, archivo de prueba), con su ruta.
- **Dueño**: quién provee el componente (paquete del sistema y su gestor, gestor de
  aplicaciones, proyecto con código en el equipo, proveedor desconocido).
- **Entorno**: para paquetes instalados, intérprete o herramienta con su ruta completa, y si es
  del sistema o del usuario.
- **Solución**: agrupa hallazgos con la misma acción; tiene una sola versión objetivo, pasos
  con comandos del sistema del reporte y una verificación.
- **Verificación**: comando o procedimiento que demuestra la corrección, con el resultado
  esperado.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: En el reporte de la máquina de desarrollo usado como referencia (754
  soluciones), ninguna solución de un programa compilado pide herramientas de desarrollo en la
  carpeta del programa (hoy: 185).
- **SC-002**: El 100 % de las soluciones de paquetes instalados usan el intérprete del mismo
  entorno, con su ruta completa (hoy: 0 de 81).
- **SC-003**: En entornos de prueba de cada origen (programa de paquete del sistema, programa
  de gestor de aplicaciones, programa con código en el equipo, paquete en entorno de usuario,
  paquete del sistema, archivo de proyecto con dependencia directa y transitiva) y de cada
  sistema (al menos Debian/Ubuntu, RHEL/Fedora, Alpine, macOS y Windows), ejecutar los pasos de
  la guía y volver a analizar elimina el hallazgo en el 100 % de los casos con comando
  ejecutable.
- **SC-004**: Ninguna solución del reporte tiene dos versiones objetivo distintas entre título,
  pasos, comando y verificación.
- **SC-005**: Ningún comando de un reporte contiene herramientas o sintaxis de otro sistema
  operativo (por ejemplo `sudo` o `/bin/` en Windows, `apt` en macOS o en RHEL), comprobado en
  reportes de referencia de cada sistema.
- **SC-006**: El 100 % de las soluciones incluye verificación; al menos el 90 % de ellas con un
  comando ejecutable (el resto, con un procedimiento manual concreto).
- **SC-007**: Un operador que lee una solución de cualquier origen puede decir en menos de 30
  segundos qué tiene que actualizar (qué aplicación, qué entorno o qué archivo) y con qué
  comando.
- **SC-008**: En el reporte de referencia, los hallazgos en archivos de prueba (hoy 17
  soluciones) quedan fuera del plan priorizado y visibles como "archivo de prueba".

## Assumptions

- Se sigue con la herramienta actual en Go y con un binario por plataforma; no se cambia de
  lenguaje (decisión del responsable).
- Los comandos de Windows se escriben para PowerShell, la shell por defecto de los Windows
  soportados.
- La identificación del dueño reutiliza lo que el análisis ya conoce (inventario de paquetes
  del sistema, procedencia de archivos, proyectos encontrados). Si no se puede identificar, el
  dueño es "proveedor desconocido" y la guía lo dice, en vez de adivinar.
- Para dependencias transitivas, se usa la información del lockfile cuando la tiene; si no se
  puede saber si es directa o transitiva, la guía cubre los dos casos.
- No se agregan nuevos ecosistemas ni detectores: se corrigen las guías de los que ya existen.
- Las guías siguen siendo "solo guía" para dependencias de aplicaciones: la herramienta no
  ejecuta herramientas de desarrollo en nombre del operador.
- Los reportes y guías anteriores no se regeneran solos: el cambio se ve en el siguiente
  análisis.
