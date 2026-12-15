# Protocolo: el análisis de un equipo

Lo que produce `padrino analizar` y lo que, desde la fase 3, el agente de PADRINO manda al servidor.
Está en el repo público a propósito: cualquiera puede comprobar qué sale de un equipo.

**Principio:** los registros no salen del equipo. El análisis lleva **hallazgos y un resumen**; nunca el
mensaje de un evento ni sus campos crudos. Lo comprueba `tests/nucleo/test_analisis.py`.

```bash
padrino analizar                                # este equipo, últimos 30 días → salidas/analisis_EQUIPO_FECHA.json
padrino analizar --dias 7 --salida equipo.json
padrino analizar --anonimizar                   # para compartirlo fuera de la empresa
padrino analizar --desde-archivo datos/linux/eventos_ejemplo.json   # con eventos de ejemplo
```

El código está en `padrino/nucleo/analisis.py`: `construir()` lo arma, `guardar()` lo escribe y
`cargar()` lo lee y lo valida (es lo que usa PADRINO Pro para unir la flota).

## ¿Anonimizado o no?

**Por defecto va sin anonimizar.** Su destino es la flota de la propia empresa: ahí hay que saber qué
equipo es cuál y qué IP bloquear, y la misma IP en dos equipos tiene que verse como la misma. Los
marcadores del anonimizador (`IP_1`, `USUARIO_1`...) se numeran en cada equipo, así que no se pueden
comparar entre equipos: el `IP_1` de uno y el de otro pueden ser direcciones distintas.

Con `--anonimizar` se ocultan el equipo, las cuentas, las IPs, los SIDs, las rutas de usuario y los
correos, para compartirlo fuera (por ejemplo, para pedir ayuda). El archivo lo dice en `anonimizado`, y
quien une la flota **no debe correlacionar** análisis anonimizados.

Las cuentas del sistema (`root`, `nobody`...) se dejan visibles aun anonimizado: son iguales en todos los
equipos y saber que alguien intentó entrar como root importa.

## Formato (versión 1)

```json
{
 "formato": "padrino-analisis",
 "version_formato": 1,
 "padrino": "0.2.0",
 "generado": "2026-12-06T12:00:00",
 "equipo": "servidor-demo",
 "plataforma": "linux",
 "anonimizado": false,
 "periodo": {"desde": "2026-10-31T20:30:33", "hasta": "2026-11-30T20:30:33"},
 "revisado": {"logs": ["journald"], "seguridad": true},
 "resumen": {
  "eventos": 1406,
  "por_nivel": {"advertencia": 126, "critico": 5, "error": 68, "info": 1207},
  "fuentes": 16,
  "estado": "rojo",
  "hallazgos": {"alta": 11, "media": 10, "baja": 3}
 },
 "hallazgos": [
  {
   "clave": "inicio_fallido",
   "categoria": "seguridad",
   "titulo": "Intentos fallidos de inicio de sesión por SSH",
   "gravedad": "alta",
   "explicacion": "…",
   "recomendacion": "…",
   "cantidad": 97,
   "primero": "2026-11-02T09:38:52",
   "ultimo": "2026-11-30T17:29:16",
   "objetos": [["root desde 203.0.113.45", 16, "2026-11-27T03:12:41", "2026-11-27T03:18:17"],
               ["admin desde 203.0.113.45", 10, "2026-11-27T03:12:05", "2026-11-27T03:19:41"]],
   "ips": [["203.0.113.45", 40, "2026-11-27T03:12:05", "2026-11-27T03:19:53"],
           ["198.51.100.77", 12, "2026-11-09T03:43:04", "2026-11-09T03:48:34"]],
   "rafagas": [{"grupo": "203.0.113.45", "inicio": "2026-11-27T03:12:05", "fin": "2026-11-27T03:19:53", "cantidad": 40}]
  }
 ]
}
```

| Campo | Qué es |
|---|---|
| `formato`, `version_formato` | Siempre `padrino-analisis`. La versión sube si un campo cambia de significado o desaparece; agregar un campo nuevo no la sube. Quien lee rechaza versiones mayores a la que conoce |
| `padrino` | Versión de PADRINO que hizo el análisis |
| `generado` | Cuándo se hizo, hora local del equipo, ISO 8601 sin zona |
| `equipo` | Nombre del equipo (el más frecuente en sus eventos; si no hay eventos, el del sistema). `EQUIPO_1` si va anonimizado |
| `plataforma` | `windows` o `linux` |
| `anonimizado` | `true` si se generó con `--anonimizar` |
| `periodo.desde`, `periodo.hasta` | Rango revisado. `desde` es `null` con `--dias 0` (todo el historial) |
| `revisado.logs` | Qué se leyó: `System`, `Application`, `Security` en Windows; `journald` o los archivos de `/var/log` en Linux |
| `revisado.seguridad` | `false` si faltaron permisos para lo de seguridad (Security sin administrador; journal sin `sudo` ni grupo `adm`). Un equipo así puede tener problemas que no aparecen |
| `resumen.eventos`, `por_nivel`, `fuentes` | Cuántos eventos se revisaron, por nivel, y de cuántos programas distintos |
| `resumen.estado` | Semáforo: `rojo` si hay algo de gravedad alta, `ambar` si hay media, `verde` si no |
| `resumen.hallazgos` | Cuántos hallazgos hay de cada gravedad |
| `hallazgos[]` | Primero los de salud y luego los de seguridad; en cada grupo, del más grave al menos grave |

Cada hallazgo:

| Campo | Qué es |
|---|---|
| `clave` | Clave del catálogo único (`padrino/nucleo/catalogo.py`), la misma en Windows y en Linux |
| `categoria` | `salud` o `seguridad` |
| `titulo`, `explicacion`, `recomendacion` | Textos de la regla, en español. No traen datos del equipo |
| `gravedad` | `alta`, `media` o `baja`. Puede ser mayor que la de la regla si hubo ráfagas |
| `cantidad` | Eventos que cayeron en la regla |
| `primero`, `ultimo` | Primera y última vez |
| `objetos` | `[objeto, veces, primero, ultimo]` de más a menos veces: la cuenta y su origen, el disco, el servicio, el programa... con la primera y la última vez de cada uno |
| `ips` | `[ip, veces, primero, ultimo]` de las IPs que aparecen en los objetos, sin las locales. Es lo que se compara entre equipos |
| `rafagas` | Intentos seguidos que superaron el umbral (5 en 10 minutos en `inicio_fallido`). En Linux `grupo` es la IP; en Windows va vacío |

**Actividad fuera de horario** (`fuera_de_horario`, solo con `--horario "L-V 8-19"`): junta los inicios
de sesión remotos, las cuentas creadas y las cuentas agregadas a administradores que pasaron fuera de
ese horario. Es una segunda mirada a eventos que ya están en sus propios hallazgos: no se los quita, así
que la suma de `cantidad` cuenta esos eventos dos veces. Cada objeto dice qué fue
(`"Inicio remoto: ana desde 203.0.113.7"`, `"Usuario creado: soporte2"`); al anonimizar, la etiqueta se
queda y la cuenta y la IP se ocultan. El horario va en `explicacion`. La hora es la del equipo.

## Inventario de software (opcional)

Solo con `padrino analizar --inventario`: el análisis lleva además la llave `inventario`. Sin esa
opción la llave **no aparece** (no va como `null`), así que los análisis de antes siguen siendo
válidos y no hace falta subir la versión del formato.

```json
 "inventario": {
  "fuente": "dpkg",
  "programas": [
   {"nombre": "adduser", "version": "3.137ubuntu1", "editor": "Ubuntu Developers"},
   {"nombre": "openssh-server", "version": "1:9.6p1-3ubuntu13.5", "editor": "Ubuntu Developers"}
  ]
 }
```

| Campo | Qué es |
|---|---|
| `fuente` | De dónde salió: `registro` (Windows), `dpkg` (Debian, Ubuntu) o `rpm` (Fedora, RHEL, openSUSE) |
| `programas[]` | Un programa por elemento, sin repetidos y en orden alfabético. Exactamente `nombre`, `version` y `editor`, los tres como texto (`""` si el sistema no lo da) |

- **Windows**: las claves `Uninstall` del registro, en la vista de 64 y de 32 bits y las de cada usuario
  cargado en `HKEY_USERS`. Se dejan fuera los componentes del sistema y las actualizaciones de otro
  programa, como en "Aplicaciones instaladas". Sin administrador solo se ven las del usuario actual.
- **Linux**: los paquetes instalados de `dpkg-query` o de `rpm -qa`. El editor es el mantenedor del
  paquete o el vendor, **sin el correo**. No cubre snap, flatpak ni lo compilado a mano.
- Es el inventario del equipo donde corre `padrino`: con `--desde-archivo` no se toma (lo avisa) y el
  análisis sale sin la llave.
- `--anonimizar` no lo cambia: nombres de programas, versiones y editores no identifican a nadie.

`padrino inventario` muestra la misma lista sin hacer el análisis; con `--salida X.csv` la guarda en CSV
(con BOM, para Excel) y con `--salida X.json` en un documento propio: `formato: "padrino-inventario"`,
`version_formato: 1`, `padrino`, `generado`, `equipo`, `plataforma`, `fuente` y `programas`.

## Postura del equipo (opcional)

Solo con `padrino analizar --postura`: el análisis lleva además la llave `postura`, con el estado de
seguridad del equipo **hoy** (los hallazgos dicen qué pasó; la postura, cómo está). Como el inventario,
sin la opción la llave **no aparece** y el formato sigue en la versión 1.

```json
 "postura": {
  "sistema": {"nombre": "Windows 11 Pro", "version": "24H2", "compilacion": "26100.2605",
              "edicion": "Professional", "tipo": "Client"},
  "revisiones": [
   {"clave": "firewall", "titulo": "Firewall encendido", "estado": "riesgo", "gravedad": "alta",
    "detalle": "apagado en el perfil público", "explicacion": "...", "recomendacion": "..."},
   {"clave": "auditoria", "titulo": "Auditoría de seguridad activada", "estado": "sin_revisar",
    "gravedad": null, "detalle": "se revisa como administrador", "explicacion": "...", "recomendacion": "..."}
  ]
 }
```

| Campo | Qué es |
|---|---|
| `sistema` | Exactamente `nombre`, `version`, `compilacion`, `edicion` y `tipo`, como texto. En Windows 11 el nombre se corrige por la compilación (el registro sigue diciendo "Windows 10") |
| `revisiones[]` | Una por revisión, primero los riesgos (de alta a baja), luego lo que no se pudo revisar y al final lo que está bien |
| `estado` | `riesgo`, `sin_revisar` o `bien`. Lo que no se pudo comprobar es `sin_revisar`, **nunca** `bien` |
| `gravedad` | `alta`, `media` o `baja` solo en un `riesgo`; `null` en los demás |
| `clave` | Una del catálogo de `padrino/nucleo/postura.py` (`antivirus`, `cifrado_disco`, `firewall`, `escritorio_remoto`, `smb1`, `uac`, `actualizaciones`, `administradores`, `cuentas_sin_uso`, `auditoria`, `acceso_remoto`, `respaldo`...) |

- **Windows**: el registro (firewall, Escritorio remoto, SMBv1, UAC; las directivas de grupo mandan
  sobre el valor local) y una llamada a PowerShell (Defender, Centro de seguridad, última
  actualización instalada, cuentas y administradores locales). Sin administrador no se revisan la
  auditoría ni el cifrado por WMI; salen `sin_revisar`.
- **Linux** (claves propias: `actualizaciones_automaticas`, `reinicio_pendiente`, `ssh_root`,
  `ssh_contrasenas`): archivos de configuración y comandos de solo lectura (ufw, firewalld, apt o rpm,
  `sshd_config` con sus `Include`, `/etc/group`, `lastlog`, `lsblk`). Como root se agregan las reglas
  de nftables y la configuración efectiva de SSH (`sshd -T`). En WSL el firewall y el cifrado son los
  de Windows: salen `sin_revisar`. `ssh_contrasenas` no aparece si no hay servidor SSH.
- **Las dos** (`acceso_remoto`): busca en el software instalado programas que dejan controlar el
  equipo desde internet (AnyDesk, TeamViewer, RustDesk, ScreenConnect, VNC...; la lista está en
  `ACCESO_REMOTO`). El detalle trae nombre y versión de cada uno. En Windows revisa también lo marcado
  como componente del sistema, que no sale en "Aplicaciones instaladas", y lo dice: "(oculto en
  Aplicaciones instaladas)". Si no se pudo leer el software instalado, sale `sin_revisar`. La lista de
  programas no viaja en la postura: solo el detalle de esta revisión.
- **Las dos** (`respaldo`, con `--respaldo RUTA`): la fecha del archivo más nuevo de la carpeta de
  respaldos (un NAS, un disco USB), contando la fecha de modificación y la de creación (Windows) o de
  cambio (Linux), porque muchos programas copian conservando la fecha del original. Hasta 3 días,
  `bien`; hasta 7, riesgo medio; más, o la carpeta vacía o no encontrada, riesgo alto. Sin
  `--respaldo`, permiso denegado o más de 200,000 archivos sin uno reciente: `sin_revisar`. El detalle
  lleva la fecha, la edad y cuántos archivos se vieron; **nunca la ruta** (puede traer el nombre del
  servidor o de una persona).
- Es la postura del equipo donde corre `padrino`: con `--desde-archivo` no se toma.
- Con `--anonimizar`, el detalle de `administradores` y `cuentas_sin_uso` no lleva los nombres de las
  cuentas, y el de las demás pasa por el anonimizador.

`padrino postura` muestra las revisiones sin hacer el análisis; con `--salida X.json` las guarda en un
documento propio: `formato: "padrino-postura"`, `version_formato: 1`, `padrino`, `generado`,
`plataforma`, `sistema` y `revisiones`.

## Qué nunca lleva

- El mensaje de ningún evento, ni `datos` (campos crudos de Windows) ni `campos` (UID, PID y arranque
  de Linux).
- Rutas, usuarios o IPs que no estén en los objetos de un hallazgo.
- Del inventario: rutas de instalación, a qué usuario pertenece un programa ni correos de
  mantenedores.
- De la postura: contraseñas, claves de recuperación de BitLocker ni el contenido de archivos.
- Nada del equipo que lo lee (quien une la flota no agrega ni quita datos de un análisis).
