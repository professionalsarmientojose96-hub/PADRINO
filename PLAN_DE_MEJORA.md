# Plan — PADRINO (Platform Audit, Detection & Response for Infrastructure, Nodes & Operations)

**PADRINO** es *el padrino* de la familia: la versión Pro híbrida que junta a AWELA (Windows) y AWELO
(Linux) para vigilar **varios equipos a la vez**, con historial, alertas y un panel. Lo que AWELA y
AWELO hacen en un equipo, PADRINO lo hace en toda la infraestructura de una empresa.

```
AWELA    → Advanced Windows Event Log Analyzer       (la wela, Windows)       ✅ 4.0 LTS
AWELO    → A Watchful Eye on Linux Operations        (el welo, Linux)         ✅ 4.0 LTS
PADRINO  → Platform Audit, Detection & Response for  (el padrino, Pro híbrida) ← este plan
           Infrastructure, Nodes & Operations
```

**Modelo: *open core* con licencia MIT.** Lo que corre en cada equipo es abierto, para que cualquiera
pueda revisar qué lee y qué envía. Lo que une a muchos equipos (correlación, servidor, panel, alertas)
es la parte de pago.

Cada fase termina en algo que funciona y se puede subir por sí solo. Las tareas están pensadas como
**un commit cada una** (los mensajes son sugerencias, en el estilo `[JSC:ADD]` / `[JSC:FIX]`). La
columna **Repo** dice dónde va cada una: **Core** (público) o **Pro** (privado).

---

## Qué es "híbrido" en PADRINO

1. **Windows y Linux juntos:** los mismos hallazgos, la misma escala de gravedad y un solo reporte.
2. **Local y central:** cada equipo analiza sus propios registros (como hoy AWELA y AWELO) y solo manda
   un resumen al servidor central. Funciona en la red de la empresa o en la nube.
3. **Más adelante, teléfonos de la empresa**, a través del MDM que ya usen.

---

## Open core: qué es abierto y qué es de pago

| **PADRINO Core** — repo público `PADRINO`, licencia **MIT** | **PADRINO Pro** — repo privado `PADRINO-Pro`, licencia comercial |
|---|---|
| Núcleo: formato de evento, motor de reglas, catálogo de hallazgos | Unir varios equipos: reporte de flota |
| Anonimización y exportación | **Correlación entre equipos** (la misma IP atacando a varios) |
| Lectores de Windows y Linux, reglas de salud y seguridad | Servidor central: API, base de datos, historial |
| Reporte HTML de **un** equipo y comando `padrino` | Panel web, usuarios y roles, bitácora de auditoría |
| **Agente** y el **formato de lo que envía** al servidor | Alertas, reportes ejecutivos programados, retención |
| Auditor de Android por `adb` y reglas de móviles | Conectores con MDM (Android Management API, Intune) |
| Instaladores del agente | Despliegue del servidor (Docker) y soporte |

**La regla para decidir de qué lado va algo nuevo:** si sirve para revisar **un** equipo, es Core; si
solo tiene sentido con **varios**, es Pro.

Por qué así:

- **Confianza:** el agente corre con permisos altos en los equipos del cliente; al ser abierto, la
  empresa puede comprobar que solo envía hallazgos y resúmenes.
- **El núcleo ya es público:** sale de AWELA y AWELO, que ya tienen licencia MIT; cerrarlo no
  protegería nada.
- **Portafolio y alcance:** el Core se ve en GitHub, con tests y CI, y es la puerta de entrada a Pro.
- **Pro depende de Core, nunca al revés:** Pro instala Core como paquete (una versión fija, por tag) y
  le agrega lo suyo. Core funciona completo sin Pro.

---

## Decisiones de arranque

| Tema | Decisión | Por qué |
|---|---|---|
| Repositorios | **`PADRINO`** (público, Core) y **`PADRINO-Pro`** (privado) | El nombre visible en el portafolio es el abierto; lo de pago queda aparte |
| Licencias | Core: **MIT**, igual que AWELA y AWELO. Pro: licencia comercial propia | MIT da confianza y adopción; lo valioso está en Pro |
| Contribuciones a Core | Bajo MIT, sin acuerdo extra (CLA) | Lo que llega con MIT se puede usar también en Pro |
| Relación con AWELA y AWELO | Se **copia** el código de las dos versiones 4.0.0 a Core; **las LTS no se tocan** | Quien usa las LTS no ve cambios; las correcciones de seguridad se aplican en los dos lados |
| Lenguaje | Python 3.10+ | Mismo stack de la familia |
| Agente (Core) | **Sin dependencias** en Linux; solo `pywin32` en Windows | Igual que hoy: fácil de instalar en servidores |
| Servidor central (Pro) | Python + **FastAPI** + **SQLite** (PostgreSQL cuando haga falta) | Pocas piezas, se instala en una VM pequeña o con Docker |
| Panel (Pro) | HTML generado en el servidor con el mismo estilo del reporte + Chart.js | Reusa lo que ya existe; sin framework de frontend |
| Demos | En GitHub Pages del repo **público**: la de un equipo y la de flota (solo el HTML ya generado, con datos sintéticos) | Pages en un repo privado requiere plan de pago, y el HTML no expone el código de Pro |
| Desarrollo | `pytest` + CI en Windows y Linux en los dos repos | Igual que la familia |
| Dónde probar | Tu Windows + Ubuntu en WSL = **una flota híbrida de dos equipos** | No necesitas más computadoras; la CI agrega Debian, Fedora y Windows Server |
| Ramas | `main` para la base; `padrino-0.1`, `padrino-0.2`… por fase, en el repo que toque | Mismo flujo que la familia |
| Versiones | 0.1 a 0.5 por fase; **1.0** cuando esté listo para una empresa. Pro declara qué versión de Core usa | Deja claro que antes de 1.0 no es para producción |

---

## Principio central: los registros no salen del equipo

El agente lee y evalúa los registros **en el propio equipo** y al servidor solo manda:

- los **hallazgos** (clave, gravedad, cantidad, primera y última vez, objetos, ráfagas);
- un **resumen** (eventos revisados, logs leídos, permisos, versión del agente);
- el **inventario de software** instalado (nombre, versión y editor de cada programa o paquete), si el
  administrador lo activa.

Los mensajes completos de los eventos **no viajan** salvo que el administrador lo active para un
hallazgo concreto. Como el agente y el formato de envío están en Core, **cualquiera puede verificarlo**.

---

## Arquitectura

```
 ─────────────────────── PADRINO Core (público, MIT) ───────────────────────
 Equipo Windows                 Equipo Linux                 Android por adb
 ┌──────────────────┐           ┌──────────────────┐         ┌──────────────┐
 │ agente PADRINO   │           │ agente PADRINO   │         │ auditor adb  │
 │ lector Windows   │           │ lector Linux     │         │ (un teléfono)│
 │ núcleo: reglas   │           │ núcleo: reglas   │         └──────────────┘
 └────────┬─────────┘           └────────┬─────────┘
          │ HTTPS + token del equipo     │
 ─────────┼──────────────────────────────┼──── PADRINO Pro (privado) ───────
          └──────────────┬───────────────┘           MDM (Intune, Android Ent.)
                         ▼                                          │ API
              ┌────────────────────────────────────────────────────▼───┐
              │ servidor PADRINO                                       │
              │ API → SQLite → correlación entre equipos → alertas     │
              │ panel web · reportes programados (PDF) · bitácora      │
              └────────────────────────────────────────────────────────┘
```

---

## Estructura objetivo (al terminar la fase 4)

```
PADRINO/                         ← público, MIT
├── padrino/
│   ├── nucleo/                  # lo común, tomado de AWELA y AWELO
│   │   ├── evento.py            # formato único de evento (+ plataforma)
│   │   ├── reglas.py            # motor: Event ID + fuente (Windows) y fuente + patrón (Linux)
│   │   ├── catalogo.py          # claves únicas de hallazgo
│   │   ├── anonimizar.py        # patrones de Windows y de Linux juntos
│   │   ├── exportar.py
│   │   └── reporte/             # HTML con semáforo de un equipo
│   ├── windows/                 # lector y reglas de AWELA
│   ├── linux/                   # lectores, arranques, registros y reglas de AWELO
│   ├── analisis.py              # hallazgos + resumen de un equipo (lo que se envía)
│   └── agente/                  # recolecta, evalúa y envía; servicio de Windows / systemd
├── docs/protocolo.md            # qué envía el agente, campo por campo
├── main.py                      # padrino [eventos|salud|seguridad|reporte|analizar|agente]
├── datos/  tests/  scripts/     # ejemplo sintético, tests, instaladores del agente
├── .github/workflows/ci.yml     # Windows + Ubuntu + Debian + Fedora, demo en Pages
├── LICENSE                      # MIT
└── README.md

PADRINO-Pro/                     ← privado, comercial
├── padrino_pro/
│   ├── flota.py                 # unir y correlacionar varios equipos
│   ├── reporte_flota/           # reporte de varios equipos
│   ├── servidor/                # API, base de datos, panel, usuarios, bitácora
│   ├── alertas/                 # correo, webhook, reportes programados
│   └── mdm/                     # conectores con Android Management API e Intune
├── datos/                       # flota SINTÉTICA de ejemplo (Windows + Linux + teléfonos)
├── tests/
├── docker-compose.yml
├── requirements.txt             # incluye padrino (Core) en una versión fija
└── LICENSE                      # comercial
```

---

## Catálogo único de claves (lo que ya coincide)

AWELA y AWELO se diseñaron con las mismas claves cuando el problema es el mismo. Eso es lo que hace
posible un reporte combinado:

| Clave | Windows | Linux |
|---|---|---|
| `apagado_inesperado` | ✅ | ✅ |
| `disco_sector`, `disco_controlador` | ✅ | ✅ |
| `servicio_caido`, `servicio_no_inicia` | ✅ | ✅ |
| `app_error` | ✅ | ✅ |
| `log_borrado` | ✅ | ✅ |
| `usuario_creado`, `admin_agregado` | ✅ | ✅ |
| `inicio_fallido`, `inicio_remoto` | ✅ (RDP) | ✅ (SSH) |
| `servicio_instalado` | ✅ | ✅ |
| `fs_danado` (en Windows se llamaba `ntfs_danado`) | ✅ | ✅ |

El catálogo completo, con títulos comunes y gravedad por plataforma, está en
`padrino/nucleo/catalogo.py` (tarea 1.3). La única gravedad que cambia es `inicio_fallido`: baja en
Windows y media en Linux (la nota del catálogo explica por qué).

Solo Windows: `pantallazo_azul`, `hardware_whea`, `driver_video`, `cuenta_bloqueada`, `app_colgada`…
Solo Linux: `kernel_panic`, `memoria_agotada`, `sudo_fallido`, `cron_modificado`, `firewall_modificado`…

---

## Fase 0 — Preparación

**Meta:** los dos repos listos y el código de las dos LTS copiado a Core, con sus tests pasando.

| # | Tarea | Repo | Commit sugerido |
|---|---|---|---|
| 0.1 | Crear el repo **público** `PADRINO` con LICENSE (MIT), `.gitignore` (salidas, bases de datos, `.env`, tokens) y README que explique el modelo *open core* | Core | `[JSC:ADD] Estructura inicial de PADRINO Core` |
| 0.2 | Copiar `winlogs/` de AWELA 4.0.0 a `padrino/windows/` y `awelo/` de AWELO 4.0.0 a `padrino/linux/` (cada `main.py` como `cli.py`), con sus tests y datos de ejemplo. Anotar el origen de cada parte | Core | `[JSC:ADD] Código tomado de AWELA 4.0.0 y AWELO 4.0.0` |
| 0.3 | CI en Windows y Ubuntu con los 53 + 125 tests tal cual | Core | `[JSC:ADD] CI inicial en Windows y Linux` |
| 0.4 | Crear el repo **privado** `PADRINO-Pro` con licencia comercial y `.gitignore`; instala Core desde GitHub por tag | Pro | `[JSC:ADD] Estructura inicial de PADRINO Pro` |

**Listo cuando:** los 178 tests de las dos LTS pasan dentro de Core, en Windows y en Linux, y Pro
puede hacer `import padrino`.

**Avance (2026-12-04, local, sin subir):**

- Core: `winlogs/` → `padrino/windows/` y `awelo/` → `padrino/linux/`. Cada `main.py` pasó a
  `cli.py` (`python -m padrino.windows.cli`, `python -m padrino.linux.cli`). Tests en
  `tests/windows/` y `tests/linux/`, datos sintéticos en `datos/windows/` y `datos/linux/`.
  `pyproject.toml` para instalarlo con pip (incluye las plantillas del reporte) y versión `0.0.1`.
- **178 tests pasan en Windows.** Las dos líneas de comandos funcionan con datos reales: el Visor de
  eventos de tu Windows y el journal de Ubuntu (WSL).
- CI escrita: Ubuntu 3.10/3.14, Windows, Debian y Fedora, lectura real e instalación con pip.
- Pro: carpeta `PADRINO-Pro/` con `padrino_pro.verificar_core()`, 4 tests que pasan contra el Core
  local, `requirements.txt` que instala Core por el tag `v0.0.1`, CI y aviso de licencia provisional.
- En WSL no hay `pytest` instalado, así que los tests en Linux se confirman en la CI.

**✅ Fase 0 completada (2026-12-06):** los dos repos están en GitHub (Core público, Pro privado), Core
tiene el tag `v0.0.1` y la CI está en verde en los dos; la de Pro instala Core desde ese tag.

**Anotado para la fase 1:** los reportes y la ayuda todavía dicen AWELA/AWELO (y `WELA · Salud` en
Windows); los eventos sintéticos de AWELO usan la fuente `"awelo"`; los scripts de tarea programada
(`Programar-Tarea.ps1`, `programar.sh`, `Install.ps1`) no se copiaron: vuelven con el agente como
servicio (tarea 3.4).

---

## Fase 1 — Núcleo común (PADRINO 0.1)

**Meta:** un solo motor, un solo formato y un solo reporte para las dos plataformas. Un comando
`padrino` que en cualquier equipo detecta si es Windows o Linux y hace lo que hoy hacen AWELA y AWELO.
Toda esta fase es **Core**.

| # | Tarea | Repo | Commit sugerido |
|---|---|---|---|
| 1.1 | `nucleo/evento.py`: formato único (`fecha, plataforma, equipo, log, nivel, fuente, event_id, mensaje, datos, campos`) y conversión desde los de AWELA y AWELO. `campos` se agregó porque las reglas de AWELO usan el arranque y la unidad del journal | Core | `[JSC:ADD] Formato único de evento` |
| 1.2 | `nucleo/reglas.py`: unir los dos motores partiendo del de AWELO, que ya extiende el de AWELA (patrones, umbrales, ráfagas por grupo); comprobar que las reglas de AWELA siguen funcionando igual | Core | `[JSC:ADD] Motor de reglas común` |
| 1.3 | `nucleo/catalogo.py`: claves únicas, títulos y gravedades; `ntfs_danado` → `fs_danado` | Core | `[JSC:ADD] Catálogo único de hallazgos` |
| 1.4 | `nucleo/anonimizar.py`: patrones de Windows (`C:\Users\…`, SIDs, dominios) + Linux (`/home/…`, `usuario@equipo`, IPv6, MAC) | Core | `[JSC:ADD] Anonimización común para Windows y Linux` |
| 1.5 | Reporte común con identidad PADRINO (acento propio) y la plataforma visible en cada hallazgo | Core | `[JSC:ADD] Reporte con identidad de PADRINO` |
| 1.6 | `main.py` con detección de plataforma y los comandos `eventos`, `salud`, `seguridad`, `reporte` | Core | `[JSC:ADD] Comando padrino para Windows y Linux` |
| 1.7 | **Pruebas de equivalencia:** con los eventos de ejemplo de AWELA y de AWELO, PADRINO da exactamente los mismos hallazgos | Core | `[JSC:ADD] Pruebas de equivalencia con AWELA y AWELO` |
| 1.8 | Demo de un equipo en GitHub Pages | Core | `[JSC:ADD] Demo de PADRINO Core` |

**Listo cuando:** `padrino reporte` funciona en tu Windows y en Ubuntu (WSL) con el mismo código, y las
pruebas de equivalencia pasan.

**Avance (2026-12-06):** tareas 1.1 a 1.7 en la rama `padrino-0.1`; 1.8 hecha en local.
312 tests pasan en Windows.

- 1.1 a 1.4: `padrino/nucleo/` con `evento.py`, `reglas.py`, `catalogo.py` y `anonimizar.py`. Los
  hallazgos y la anonimización de los eventos de ejemplo salen **idénticos** a los de AWELA y AWELO
  (comparados campo por campo antes y después); solo cambia `ntfs_danado` → `fs_danado`.
- Al juntar plataformas aparecieron dos problemas y se corrigieron: hallazgos con la misma clave se
  mezclaban (RDP y SSH en un solo `inicio_fallido`) y una regla de Linux sin fuente (`disco_lleno`) se
  disparaba con mensajes de Windows. Ahora se agrupa por clave y plataforma, y cada regla tiene la suya.
- La copia anonimizada ya no lleva `datos` (campos crudos de Windows): antes viajaban sin anonimizar,
  aunque la exportación no los sacaba.
- 1.5: `padrino/nucleo/reporte/` con identidad de PADRINO (🎩, acento fucsia) y la plataforma en cada
  hallazgo; se borraron las plantillas duplicadas de `windows/` y `linux/`.
- 1.6: `padrino/main.py` (y `python -m padrino`, y el comando `padrino` con `pip install .`) detecta la
  plataforma: `--plataforma`, si no la del archivo de `--desde-archivo`, si no el sistema. **No se
  unieron los dos parsers:** los comandos son los mismos, pero las opciones de lectura son propias de
  cada sistema (`--log System` / `--origen journald`), así que delega en el CLI de cada uno.
- Probado de verdad: `python -m padrino salud` en tu Windows (Visor de eventos) y en Ubuntu 24.04 (WSL,
  journald, 18 mil eventos); desde WSL, el reporte de la demo de Windows detectó la plataforma sola.
- 1.7: `tests/equivalencia/`. Las referencias se generaron con el código **original** de los tags
  `v4.0.0` de AWELA y `4.0.0` de AWELO (`generar_referencia.py`), así la CI compara contra las LTS sin
  sus repos. Se compara cada hallazgo campo por campo (gravedad, cantidad, fechas, objetos, ráfagas,
  textos) y la anonimización de cada evento. El único cambio permitido está declarado:
  `ntfs_danado` → `fs_danado`.
- Los ejemplos solo tenían ráfagas grandes (12, 18 y 40 intentos): un cambio de umbral de 5 a 6 no se
  notaba. Se agregaron **casos de borde sintéticos** (5 en 9 min, 4, 5 en exactamente 10 min, 5 en
  11 min). Comprobado metiendo errores a propósito: umbral 5→6, ventana 10→9, `>` por `>=` en el
  motor, una recomendación cambiada y `root` anonimizado; todos hacen fallar la prueba.
- 1.8: `demo/generar.py` arma `_site/` con una portada y el reporte de cada plataforma, generados con
  el mismo comando `padrino reporte` y los eventos sintéticos. Las cifras de cada tarjeta (eventos,
  hallazgos, graves) salen del motor de reglas y una prueba comprueba que coinciden con el reporte al que
  llevan; otra, que ninguna página trae rutas del equipo que la genera. La CI la publica solo desde `main`.
- **Cerrada con `v0.1.0`:** Pages activado, `padrino-0.1` unida a `main` con el PR #1 y la demo
  publicada.

---

## Fase 2 — Varios equipos sin servidor (PADRINO 0.2)

**Meta:** el primer valor real de Pro sin montar nada: juntar los análisis de varios equipos en un solo
reporte y encontrar lo que solo se ve al mirarlos juntos.

| # | Tarea | Repo | Commit sugerido |
|---|---|---|---|
| 2.1 | `padrino analizar --salida equipo.json`: guarda los **hallazgos y el resumen** del equipo (no los eventos). Documentar el formato en `docs/protocolo.md` | Core | `[JSC:ADD] Exporta el análisis de un equipo` |
| 2.2 | `flota.py`: unir varios análisis; semáforo por equipo y semáforo general | Pro | `[JSC:ADD] Une el análisis de varios equipos` |
| 2.3 | **Correlación entre equipos:** la misma IP con `inicio_fallido` en varios equipos (RDP en Windows y SSH en Linux), la misma cuenta creada en varios equipos el mismo día, `log_borrado` en más de un equipo | Pro | `[JSC:ADD] Correlación de hallazgos entre equipos` |
| 2.4 | Reporte de flota: tabla de equipos (plataforma, semáforo, último análisis) + hallazgos correlacionados arriba | Pro | `[JSC:ADD] Reporte de flota` |
| 2.5 | Flota sintética de ejemplo (3 Windows + 3 Linux, IPs de documentación, nombres `*.example`) | Pro | `[JSC:ADD] Flota de ejemplo` |
| 2.6 | Publicar el HTML del reporte de flota de ejemplo en Pages del repo público, como vitrina de Pro | Core | `[JSC:ADD] Demo del reporte de flota de PADRINO Pro` |
| 2.7 | `padrino inventario`: software instalado con nombre, versión y editor. Windows: claves `Uninstall` del registro (64 y 32 bits, y las del usuario); Linux: `dpkg-query` o `rpm -qa`. Opcional en `padrino analizar` y documentado en `docs/protocolo.md`. Sin dependencias nuevas | Core | `[JSC:ADD] Inventario de software del equipo` |

**Listo cuando:** el análisis de tu Windows y el de tu Ubuntu (WSL) salen en un solo reporte, y una IP
sintética que ataca a los dos aparece como **un solo hallazgo correlacionado**.

**Cerrada con `v0.2.0` (2026-12-07):** las siete tareas en la rama `padrino-0.2` de los dos repos,
unida a `main` con un PR. 395 tests pasan en Core y 53 en Pro; la CI de Core lee de verdad Windows,
Ubuntu, Debian y Fedora. El *listo cuando* se cumple: con los ejemplos, 203.0.113.45 sale como un
solo hallazgo correlacionado (18 intentos en Windows y 40 en Linux), y el análisis real de tu Windows y
el de tu Ubuntu (WSL) se unen en un reporte sin correlaciones falsas.

- 2.1: `padrino analizar` (Windows y Linux) y `padrino/nucleo/analisis.py` (`construir`, `guardar`,
  `cargar`, `validar`). El formato, versión 1, está en `docs/protocolo.md`. Una prueba comprueba que
  **ningún mensaje** de los eventos entra al análisis. Lleva las IPs de cada hallazgo aparte (`ips`)
  para la correlación: la IP de documentación 203.0.113.45 ataca a los dos ejemplos, así que la 2.3 ya
  tiene con qué probar. Probado de verdad en tu Windows (sin administrador: el archivo dice
  `seguridad: false`) y en Ubuntu (WSL).
- **Decisión:** el análisis va **sin anonimizar** por defecto (ver *Decisiones*), porque los marcadores
  se numeran en cada equipo: anonimizado por equipo, `IP_1` en dos equipos puede ser otra IP y la
  correlación inventaría ataques. `--anonimizar` es para compartirlo fuera y el archivo lo marca.
- **Error de privacidad corregido** (venía de AWELA y AWELO 4.0): el reporte anonimizado ocultaba la IP
  pero no la cuenta en los objetos de los hallazgos ("ana desde IP_1", "soporte2"). Ahora
  `Anonimizador.objeto()` oculta la cuenta en las 9 reglas cuyo objeto es una cuenta; `root` y las
  demás cuentas del sistema se dejan ver, como en los mensajes. Llevado a AWELA y AWELO 4.0.1.
- Mientras duró la fase, Core fue `0.2.0.dev0` y Pro lo instaló desde la rama `padrino-0.2`. Al
  cerrar, Core es `0.2.0` y Pro (también `0.2.0`, a la par) lo instala por el tag `v0.2.0` y exige Core
  0.2 (`CORE_MINIMO`).
- 2.2: `padrino_pro/flota.py` y `python -m padrino_pro flota CARPETA`. Valida cada análisis con Core y
  descarta lo que no lo es (con el motivo, sin detener la unión); si un equipo viene dos veces se queda
  el más reciente; semáforo general = el peor. Los anonimizados entran al semáforo pero no a la
  correlación ni a la deduplicación (`EQUIPO_1` se repite entre equipos), y los equipos sin revisión de
  seguridad se marcan: su verde puede no serlo. Probado con los dos ejemplos y tus dos equipos reales.
- La CI de Core falló en los contenedores Debian y Fedora: una prueba del reporte anonimizado dependía
  del usuario que la corre (el anonimizador siempre oculta al usuario actual, y ahí es `root`). Se fijó
  el usuario en la prueba; ahora pasa también como root.
- Cada elemento de `objetos` e `ips` del análisis lleva su primera y última fecha
  (`[nombre, veces, primero, ultimo]`): sin eso no se sabe si una cuenta se creó "el mismo día" en dos
  equipos. El formato sigue en la versión 1 porque aún no se publica.
- 2.3: `padrino_pro/correlacion.py`, con las tres búsquedas del plan. Con los dos ejemplos de Core,
  203.0.113.45 sale como **un solo hallazgo** (18 intentos en Windows y 40 en Linux), que es el *listo
  cuando* de la fase; también los registros borrados en los dos. Con tus equipos reales no aparece
  ninguna correlación falsa.
- 2.4: `padrino_pro/reporte/` y `python -m padrino_pro flota CARPETA --reporte`. Usa los estilos del
  reporte de Core (leídos del paquete instalado), así los dos se ven de la misma familia. Arriba, lo
  que cruza equipos; luego la tabla de equipos y los hallazgos que se repiten (en cuántos equipos sale
  cada uno). Escapa todo lo que viene de los análisis y sustituye la plantilla en una sola pasada (un
  equipo llamado `{{CSS}}` no inyecta nada). De los archivos descartados solo muestra el nombre, no la
  ruta. Revisado en el navegador en claro, oscuro y celular.
- 2.5: `datos/flota/generar.py` en Pro escribe el análisis de 6 equipos **sintéticos** (3 Windows y
  3 Linux, `*.example`, IPs de documentación). Los eventos pasan por las reglas y `construir` de Core,
  así que cada archivo es lo que daría `padrino analizar`. La historia muestra las tres correlaciones:
  203.0.113.77 intenta entrar en caja-01 y contabilidad (RDP) y en web-01 (SSH); al día siguiente
  aparece `soporte_ti` en contabilidad y en respaldos, y se borran registros en contabilidad y web-01.
  Hay un equipo verde, uno ámbar sin revisión de seguridad (recepción: también la atacaron, pero sin
  Security no se ve) y un disco dañándose. Una prueba regenera los archivos y exige que coincidan con
  los subidos: si cambian las reglas de Core, hay que regenerarlos.
- 2.6: la demo de Pages suma `flota.html`, el reporte de la flota de ejemplo, y una tarjeta de Pro en
  la portada. La CI de Core no puede generarlo (Pro es privado): se genera en Pro con
  `datos/flota/vitrina.py ../PADRINO/demo/flota.html` y se sube aquí ya hecho; `demo/generar.py` solo
  lo copia. En modo vitrina el reporte avisa que los datos son inventados y enlaza a la portada, en
  lugar del aviso de datos reales. Las pruebas de Core revisan esa página como cualquier dato que
  entra de fuera: solo equipos `*.example`, solo IPs de documentación, sin el aviso de datos reales y
  sin mencionar en ninguna página lo que Pro aún no anuncia. Una prueba de Pro (solo en local) exige que
  la copia de Core coincida con lo que genera hoy: si cambia Core o Pro, hay que regenerarla.
- 2.7: `padrino inventario` y `padrino analizar --inventario`. Windows lee las claves `Uninstall` del
  registro con `winreg` (64 y 32 bits y cada usuario de `HKEY_USERS`, sin componentes del sistema ni
  actualizaciones de otro programa); Linux, `dpkg-query` o `rpm -qa`, con el editor sin correo. Solo
  nombre, versión y editor: ni rutas ni usuarios. La llave `inventario` del análisis solo aparece si se
  pide, así que los análisis de antes (y la flota de ejemplo de Pro) siguen igual. Con
  `--desde-archivo` no se toma, porque sería el del equipo que lo corre y no el del archivo. Probado de
  verdad: 47 programas en tu Windows (los mismos que cuenta PowerShell aparte) y 527 paquetes en Ubuntu
  (WSL), los mismos que `dpkg -l`. La CI lo prueba en el servidor Windows, el Ubuntu, y con dpkg en
  Debian y rpm en Fedora.

---

## Fase R — Robustecer: un equipo a fondo (PADRINO 0.3)

**Meta:** que PADRINO responda lo que de verdad le preocupa al dueño de una PyME: el ransomware, perder
los datos, el exempleado que sigue entrando y tener con qué demostrar que el equipo está cuidado. Hasta
la 0.2 todo sale de los registros de eventos; esta fase agrega el **estado** del equipo (la postura) y
lee los canales de Windows que la API antigua no ve. Va antes del servidor porque todo funciona con
archivos y no depende de las entrevistas.

Decidido el 2026-12-13: las mejoras van solo en PADRINO; AWELA y AWELO siguen como LTS y reciben solo
su instalador (4.0.2).

| # | Tarea | Repo | Commit sugerido |
|---|---|---|---|
| R.1 | Lector de canales modernos de Windows (`EvtQuery`): `Microsoft-Windows-Windows Defender/Operational` y el del Firewall, que se leen sin administrador. La API de hoy (`OpenEventLog`) solo abre System, Application y Security | Core | `[JSC:ADD] Lector de canales modernos de Windows` |
| R.2 | Reglas de Defender: amenaza detectada (1116) y si se limpió (1117), protección en tiempo real o análisis apagados (5001, 5010, 5012), firmas que no se actualizan (2001, 2004) | Core | `[JSC:ADD] Reglas de Microsoft Defender` |
| R.3 | Señales previas a un ransomware: política de auditoría cambiada (4719), tarea programada creada (4698), y borrado de copias de seguridad de Windows (`vssadmin`, `wbadmin`, `bcdedit`) cuando la auditoría de procesos con línea de comandos (4688) o el registro de PowerShell (4104) lo dejan ver. Cada Event ID se comprueba contra la documentación de Microsoft antes de usarlo | Core | `[JSC:ADD] Señales previas a un ransomware` |
| R.4 | `padrino postura` en Windows: antivirus (activo, tiempo real, antigüedad de firmas, protección contra alteraciones), cifrado del disco, firewall por perfil, Escritorio remoto, SMBv1, última actualización instalada, administradores locales, cuentas activas sin contraseña o sin usarse en 30 días, auditoría y versión del sistema. Lo que no se puede revisar sin administrador sale como "sin revisar", nunca como "bien" | Core | `[JSC:ADD] Postura del equipo en Windows` |
| R.5 | `padrino postura` en Linux: firewall (ufw, firewalld o nftables), actualizaciones automáticas, última actualización, reinicio pendiente, SSH (root y contraseñas), miembros de sudo/wheel, cifrado del disco, cuentas sin usarse y versión del sistema | Core | `[JSC:ADD] Postura del equipo en Linux` |
| R.6 | Programas de acceso remoto en el inventario (AnyDesk, TeamViewer, RustDesk, UltraViewer, ScreenConnect…): una revisión de la postura, porque son la puerta de los fraudes de "soporte técnico" | Core | `[JSC:ADD] Programas de acceso remoto en la postura` |
| R.7 | Fuera de horario: `--horario 8-19 --dias L-V` marca los inicios remotos, cuentas creadas y administradores agregados fuera del horario de la empresa | Core | `[JSC:ADD] Actividad fuera de horario` |
| R.8 | Respaldos: `--respaldo RUTA` revisa qué tan viejo es el archivo más reciente de la carpeta de respaldos (un NAS, un disco USB) y las fallas de Copias de seguridad de Windows Server | Core | `[JSC:ADD] Revisión de respaldos` |
| R.9 | "Qué hacer": pasos concretos para el técnico en cada hallazgo y en cada revisión de la postura | Core | `[JSC:ADD] Pasos de qué hacer en cada hallazgo` |
| R.10 | La postura dentro del análisis (llave opcional `postura`, como `inventario`), en el semáforo y en el reporte HTML | Core | `[JSC:ADD] Postura en el análisis y el reporte` |
| R.11 | Instalador de Windows (Inno Setup + Python embebible: el equipo no necesita tener Python) y `.deb` para Linux, con desinstalador, modo silencioso, análisis diario opcional y sumas SHA-256 | Core | `[JSC:ADD] Instaladores de PADRINO` |
| R.12 | Fin de soporte: tabla curada (con la fuente de cada fecha) de sistemas y programas comunes; con la postura y el inventario, cada equipo sale con su fecha, y "sin soporte" solo si además no recibe actualizaciones | Pro | `[JSC:ADD] Fin de soporte de sistemas y programas` |
| R.13 | Programas autorizados por la empresa y programas que solo aparecen en un equipo | Pro | `[JSC:ADD] Programas autorizados y fuera de lo común` |
| R.14 | Bajas: la misma cuenta sin usarse en varios equipos; equipos sin respaldo o con respaldo viejo | Pro | `[JSC:ADD] Cuentas y respaldos en la flota` |
| R.15 | Reporte mensual para la dirección, con la marca del proveedor de TI, en HTML y PDF (con el navegador del equipo, sin dependencias nuevas) | Pro | `[JSC:ADD] Reporte mensual con marca del proveedor` |
| R.16 | Alertas por correo y Telegram de lo grave y lo que cruza equipos, sin repetir, para correr con una tarea programada | Pro | `[JSC:ADD] Alertas por correo y Telegram` |
| R.17 | Equivalencia de cada revisión con las salvaguardas de CIS Controls v8 (IG1). Antes: revisar su licencia (CC BY-NC-ND) y citar solo los números | Pro | `[JSC:ADD] Equivalencia con CIS Controls IG1` |

**Listo cuando:** en tu Windows (sin y con administrador) y en tu Ubuntu (WSL), `padrino postura` da un
resultado que coincide con lo que se revisa a mano. La detección que Defender guarda en el equipo sale
como hallazgo. PADRINO, AWELA y AWELO se instalan y desinstalan limpios con su instalador.

- R.1: `padrino/windows/canales.py` lee Defender, Firewall y PowerShell con `EvtQuery` (el XML se
  convierte en evento con `de_xml`, que es puro y se prueba sin Windows). Los eventos traen `datos` en
  su orden y `campos` por nombre; la hora UTC del canal se pasa a hora local, como los logs clásicos.
  Defender entra por defecto en `seguridad`, `reporte` y `analizar`. Se lee sin administrador.
- R.2 y R.3: 8 reglas nuevas, solo de Windows. Los Event IDs se comprobaron en la documentación de
  Microsoft (Defender, 4719, 4698, 4688); los nombres de campo, en un evento real del equipo. No se
  usa el 2003 del Firewall ni el 4104 de PowerShell: la documentación no confirma qué significan o
  cuándo se registran. `copias_borradas` reporta el comando genérico (`vssadmin delete shadows`),
  nunca la línea completa, que puede traer rutas y usuarios.
- Probado de verdad en tu Windows sin administrador: sale la detección de Defender que hay en el
  equipo (1 en el año) y 11 fallas de actualización de firmas, los mismos números que cuenta
  PowerShell aparte. 4719, 4698 y 4688 están en Security: se prueban con eventos sintéticos.
- Las pruebas de equivalencia usan ahora una copia congelada de los ejemplos de la 0.2
  (`tests/equivalencia/ejemplo_*_lts.json`), porque el ejemplo de Windows ya trae la historia de
  Defender y del ataque; las reglas nuevas se declaran en `REGLAS_NUEVAS`.
- R.4: `padrino postura` y `padrino analizar --postura`. `padrino/nucleo/postura.py` tiene el
  catálogo de revisiones y el formato (en `docs/protocolo.md`); `padrino/windows/postura.py` junta los
  hechos (registro con winreg, más **una** llamada a PowerShell) y `evaluar` decide, sin Windows, cada
  una de las 12 revisiones. Lo que no se puede comprobar sale `sin_revisar`, nunca `bien`; las
  directivas de grupo mandan sobre el valor local; un antivirus de otra marca encendido cuenta, y
  Defender en modo pasivo no; las cuentas deshabilitadas no cuentan como administradores. Al
  anonimizar, la postura no lleva nombres de cuentas. Probado en tu Windows sin administrador:
  coincide con lo que da PowerShell aparte (firewall en los tres perfiles, RDP cerrado, UAC, la
  actualización del 3 de diciembre, protección contra alteraciones apagada). Cinco errores metidos a
  propósito en la evaluación hacen fallar las pruebas.
- **Error corregido (R.4):** como administrador, la auditoría decía que faltaba todo. Leía
  `auditpol /r`, cuyo valor viene en el idioma de Windows, y supuse sin comprobarlo que en español
  decía "Correcto"; dice "Aciertos y errores". Ahora se lee `auditpol /backup`, cuya última columna es
  un número (0 a 3) que no cambia con el idioma; las pruebas usan la salida real de tu Windows. El
  cifrado por WMI, como administrador, dice "apagado", que es lo esperado en un Windows Home.
  Al corregirlo tronó: `Get-Content -Raw` de PowerShell 5.1 trae propiedades extra y `ConvertTo-Json`
  lo manda como objeto, no como texto. Se lee con `[IO.File]::ReadAllText`, y `auditoria_de` ya no
  truena si recibe algo que no es texto (la revisión queda sin revisar).
- **R.5 hecha:** `padrino/linux/postura.py`, con la misma forma que Windows (recolectar → evaluar
  puro) y el mismo catálogo, que ahora tiene recomendaciones propias de Linux. Lee sin root casi todo;
  `sshd_config` como lo entiende sshd (gana el primer valor, `Include` en su lugar, `Match` corta lo
  global). Probado en Ubuntu 24.04 (WSL): actualizaciones del 2026-12-04, automáticas activas, 1 cuenta
  en sudo, sin SSH; firewall, cifrado y últimos inicios salen sin revisar, como debe ser en WSL. Las 7
  mutaciones las atrapan las pruebas. **Pendiente:** probarlo en un Linux que no sea WSL y como root.
- **R.6 hecha:** revisión `acceso_remoto`, común a las dos plataformas (`padrino/nucleo/postura.py`):
  18 productos (AnyDesk, TeamViewer, RustDesk, UltraViewer, ScreenConnect, Splashtop, LogMeIn, GoTo
  Resolve, Chrome Remote Desktop, VNC, Ammyy, AeroAdmin, Supremo, Zoho Assist, RemotePC, DWService,
  HopToDesk, xrdp). Solo lo que deja **entrar**: VNC Viewer, el cliente de Escritorio remoto y LogMeIn
  Hamachi (una VPN) no cuentan. Encontrado = riesgo medio con nombre y versión; sin inventario = sin
  revisar. En Windows revisa también lo marcado `SystemComponent = 1`, que "Aplicaciones instaladas" no
  muestra, y lo señala como oculto; el inventario del análisis sigue igual. Probado en tu Windows
  (127 programas, 81 ocultos: los mismos que cuenta PowerShell aparte) y en Ubuntu (WSL, 527
  paquetes): ninguno, igual que la búsqueda aparte. Como no hay ninguno instalado, el camino real hasta
  un positivo se probó con un patrón de prueba sobre un programa que sí existe. Una prueba atrapó un
  error: el editor de Hamachi ("LogMeIn, Inc.") hacía que contara. Al revisar `--anonimizar` salió
  otro: el anonimizador volvía IP las versiones de 4 partes ("TeamViewer IP_1"); como el detalle solo
  trae nombres y versiones del inventario, que no se anonimiza, esta revisión ya no pasa por él. Las 18
  mutaciones las atrapan las pruebas. **Pendiente:** confirmar el nombre con que se instala cada
  producto la primera vez que aparezca en un equipo real.
- **R.7 hecha:** `--horario "L-V 8-19"` en `seguridad`, `reporte` y `analizar` (Windows y Linux). Cambió
  la forma: el plan decía `--dias L-V`, pero `--dias` ya es "los últimos N días"; los días van dentro del
  horario (sin días, de lunes a viernes). Admite `8:30-18:30`, listas (`L,X,V`), rangos que dan la
  vuelta (`V-L`), `0-24` y turnos que cruzan la medianoche (`16-2`: la madrugada es del turno que
  empezó el día anterior). Agrega el hallazgo `fuera_de_horario` (alta, `padrino/nucleo/horario.py`):
  inicios remotos (también root por SSH), cuentas creadas y agregadas a administradores fuera de
  horario. Es una entrada **derivada** del catálogo: no la evalúa un archivo de reglas, reusa las de
  seguridad (la primera que reconoce el evento, como en `evaluar`) y no les quita eventos. Al
  anonimizar se ocultan la cuenta y la IP del objeto. Probado con los dos ejemplos (1 en Windows, 3
  en Linux: lo mismo que cuenta aparte un script sin PADRINO) y en WSL con el journal real: 3, los
  mismos que da `journalctl` aparte (la instalación de Ubuntu el 3/12 a las 23:35). En Windows sin
  administrador no se lee Security, así que ahí no puede salir. Las 22 mutaciones las atrapan las
  pruebas; una que escapó mostró código que sobraba (el caso especial de las 24:00) y se quitó, y otra
  pidió la prueba del minuto en que empieza un turno nocturno. Salió algo de las reglas de antes: crear
  la cuenta de sistema `sshd` al instalar OpenSSH cuenta como "Usuario creado". **Pendiente:** probarlo
  como administrador en Windows (Escritorio remoto real) y decidir si las cuentas de sistema (UID < 1000)
  deben contar como usuario creado.
- **R.8 hecha:** dos partes.
  - **Carpeta de respaldos** (`--respaldo RUTA` en `postura` y `analizar --postura`, las dos
    plataformas): revisión `respaldo` de la postura con la fecha del archivo más nuevo (≤ 3 días bien,
    ≤ 7 riesgo medio, más riesgo alto; vacía o no encontrada, alto; sin la opción, "sin revisar").
    Cuenta la fecha de creación o de cambio además de la de modificación: muchos programas copian
    conservando la fecha del original, y un respaldo de hoy diría "2024". El detalle no lleva la ruta.
    Probado en tu Windows con tres carpetas (289 y 5,219 archivos recientes; `C:\Windows\Web`, 30
    archivos de 2024 → riesgo alto) y en WSL con `/var/backups` (9 archivos, 8 días: no corre el cron
    diario): los mismos conteos y fechas que PowerShell y `find`/`stat` aparte.
  - **Copias de seguridad de Windows Server**: reglas `respaldo_fallido` (alta), `respaldo_danado`
    (alta), `respaldo_con_errores` (media) y `respaldo_desactivado` (media, la copia programada se quitó:
    también es un paso previo a un ransomware). Los Event IDs salen del manifiesto del proveedor
    `Microsoft-Windows-Backup` (`Get-WinEvent -ListProvider`), no de memoria. El proveedor escribe cada
    operación dos veces (su canal y Application, con otro ID): se usa solo Application, que se lee sin
    administrador y no cuenta doble. La demo de Windows trae 5 eventos nuevos (el disco USB que se
    desconecta, etc.), que coinciden con el conteo aparte; tu Windows no tiene ninguno, igual que
    `Get-WinEvent`. Las 25 mutaciones las atrapan las pruebas; las que escaparon al principio
    mostraron una prueba floja (la postura falsa ya traía `respaldo`) y una comprobación que sobraba.
  - **Pendiente:** "sin espacio en el destino" (ID 50) y "copia cancelada" (8) solo se escriben en el
    canal propio, no en Application: no se detectan. Probar las reglas en un Windows Server real con
    respaldos. Una copia incremental que no cambió nada puede dejar la carpeta "vieja" aunque el
    respaldo corra: la recomendación pide revisar la tarea.

---

## Fase 3 — Agente y servidor central (PADRINO 0.4)

**Meta:** que cada equipo mande su análisis solo, todos los días, a un servidor que guarda la historia.

| # | Tarea | Repo | Commit sugerido |
|---|---|---|---|
| 3.1 | Servidor: API con FastAPI (`POST /api/analisis`, `GET /api/equipos`) y SQLite (equipos, análisis, hallazgos) | Pro | `[JSC:ADD] Servidor central con API y SQLite` |
| 3.2 | **Alta de equipos:** el administrador genera un código de un solo uso; el agente lo cambia por un **token propio** que se guarda con permisos restringidos. Revocar un equipo invalida su token | Pro (servidor) + Core (agente) | `[JSC:ADD] Alta y baja de equipos con token propio` |
| 3.3 | Agente: analiza, envía por HTTPS y, si no hay red, guarda y reintenta. Una opción `--mostrar` imprime exactamente lo que enviaría, sin enviarlo | Core | `[JSC:ADD] Agente que envía el análisis al servidor` |
| 3.4 | Agente como servicio: systemd en Linux y servicio o tarea programada en Windows. Con el **mínimo de permisos**: grupo `adm`/`systemd-journal` en Linux; en Windows, revisar si basta el grupo *Lectores del registro de eventos* para Security antes de pedir administrador | Core | `[JSC:ADD] Agente como servicio con permisos mínimos` |
| 3.5 | Equipos "sin reportar": si un equipo no manda nada en 48 horas, es un hallazgo (pudo apagarse, desinstalarse o ser atacado) | Pro | `[JSC:ADD] Detecta equipos que dejaron de reportar` |
| 3.6 | Historial: cada análisis se guarda; un hallazgo que se repite se reconoce como el mismo | Pro | `[JSC:ADD] Historial de hallazgos por equipo` |

**Listo cuando:** tu Windows y tu Ubuntu (WSL) mandan su análisis a un servidor local en `localhost`, y al
detener el agente de uno, el servidor lo marca como "sin reportar".

---

## Fase 4 — Panel, alertas y reportes programados (PADRINO 0.5)

**Meta:** que TI y la dirección vean el estado de todo sin abrir una terminal. Toda esta fase es **Pro**.

| # | Tarea | Repo | Commit sugerido |
|---|---|---|---|
| 4.1 | Panel web: lista de equipos con semáforo, filtro por plataforma y gravedad, detalle por equipo | Pro | `[JSC:ADD] Panel web de la flota` |
| 4.2 | Tendencias: hallazgos por día a 30 y 90 días; ¿el problema empeora o mejora? | Pro | `[JSC:ADD] Tendencias de hallazgos` |
| 4.3 | Usuarios del panel con roles (**administrador** y **lector**), contraseñas con hash fuerte, sesión que expira | Pro | `[JSC:ADD] Usuarios y roles del panel` |
| 4.4 | **Bitácora de auditoría:** quién entró, quién dio de alta o revocó equipos y quién cambió alertas. No se puede apagar desde el panel | Pro | `[JSC:ADD] Bitácora de auditoría del servidor` |
| 4.5 | Alertas por correo (SMTP) y webhook (Teams, Slack) cuando aparece un hallazgo de gravedad alta o una correlación; sin repetir la misma alerta | Pro | `[JSC:ADD] Alertas por correo y webhook` |
| 4.6 | Reporte ejecutivo semanal en PDF para la dirección | Pro | `[JSC:ADD] Reporte ejecutivo programado` |
| 4.7 | Retención configurable (90 días por defecto) y borrado automático de lo viejo | Pro | `[JSC:ADD] Retención de datos configurable` |

**Listo cuando:** un ataque sintético contra los dos equipos genera **una** alerta por correo a una
cuenta de prueba, aparece en el panel y queda en la bitácora.

---

## Fase 5 — Móviles (PADRINO 0.6)

El detalle y el porqué están en la
[fase 5 del plan de AWELO](https://github.com/professionalsarmientojose96-hub/AWELO/blob/main/PLAN_DE_MEJORA.md#fase-5--puente-a-padrino-futuro-fuera-de-este-plan-awela-y-awelo-quedan-lts).
En corto: no se leen registros del teléfono (Android no lo permite a una app normal y iOS no lo permite
de ninguna forma); se usa el MDM de la empresa.

| # | Tarea | Repo | Commit sugerido |
|---|---|---|---|
| 5.1 | Auditor por `adb` para un Android propio por USB: parche de seguridad, cifrado, ADB y opciones de desarrollador, origen de las apps | Core | `[JSC:ADD] Auditoría de Android por adb` |
| 5.2 | Reglas de móviles: root, más de 90 días sin parche, ráfaga de desbloqueos fallidos (alta); sin cifrado o bloqueo, ADB activo, apps fuera de la tienda (media) | Core | `[JSC:ADD] Reglas de seguridad para móviles` |
| 5.3 | Teléfonos sintéticos en la flota de ejemplo y en el panel | Pro | `[JSC:ADD] Teléfonos en la flota de ejemplo` |
| 5.4 | Conector con Android Management API o Microsoft Graph (Intune) | Pro | `[JSC:ADD] Conector con el MDM` |

**Listo cuando:** tu Android (con depuración USB activada por ti) aparece en el reporte con su semáforo,
y la demo muestra teléfonos sintéticos junto a los equipos.

---

## Fase 6 — Listo para una empresa (PADRINO 1.0)

| # | Tarea | Repo | Commit sugerido |
|---|---|---|---|
| 6.1 | Instaladores del agente: `.msi` o script firmado para Windows, `.deb`/`.rpm` para Linux | Core | `[JSC:ADD] Instaladores del agente` |
| 6.2 | Servidor con `docker compose` (servidor + HTTPS con certificado) | Pro | `[JSC:ADD] Despliegue del servidor con Docker` |
| 6.3 | Revisión de seguridad de los dos repos: dependencias, cabeceras HTTP, límites de la API, tokens | Core + Pro | `[JSC:FIX] Revisión de seguridad antes de 1.0` |
| 6.4 | Documentación para administradores, aviso de privacidad modelo y guía de alta de equipos | Pro | `[JSC:ADD] Documentación para empresas` |
| 6.5 | Licencia comercial de Pro y página del producto con la demo y el contacto | Pro + Core | `[JSC:ADD] Página y licencia de PADRINO Pro` |

**Listo cuando:** alguien que no eres tú instala el servidor y dos agentes solo con la documentación.

---

## Reglas de privacidad y seguridad (todas las fases)

1. **Nunca** se suben registros reales, bases de datos, tokens ni `.env` a ninguno de los dos repos.
2. **Los registros no salen del equipo:** al servidor solo van hallazgos y resúmenes (ver *Principio central*).
3. Exportaciones y reportes **anonimizados por defecto**; los datos reales solo en el servidor de la empresa.
4. La demo y los tests usan **solo flotas sintéticas**: IPs de documentación (192.0.2.x, 198.51.100.x,
   203.0.113.x) y nombres `*.example`.
5. Todo texto que viene de los registros se escapa en el panel y en los reportes.
6. Comunicación agente–servidor **solo por HTTPS**, con token por equipo y revocable.
7. Solo equipos y teléfonos **de la empresa**, con aviso de privacidad (LFPDPPP en México). Nunca
   ubicación, mensajes ni contenido personal.
8. **El código de Pro nunca se copia a Core.** Al repo público solo llega el HTML ya generado de la demo.
9. Las correcciones de seguridad que también afecten a AWELA o AWELO se publican en sus LTS (`4.0.x`).

---

## Decisiones

| Decisión | Resultado | Cuándo |
|---|---|---|
| Modelo del producto | ✅ ***Open core***: Core público con licencia **MIT**, Pro privado con licencia comercial | Decidido el 2026-12-04 |
| Anonimizar el análisis de un equipo | ✅ **Sin anonimizar por defecto**; `--anonimizar` para compartirlo fuera, y Pro no correlaciona análisis anonimizados | Decidido el 2026-12-06 |
| Dónde corre el servidor | Pendiente. Recomendación: primero en la red de la empresa (menos responsabilidad sobre datos ajenos); nube propia (SaaS) después | Antes de la fase 3 |
| Canales de alertas | Pendiente. Recomendación: correo y webhook genérico; lo demás a pedido | Antes de la fase 4 |

---

## Orden y esfuerzo estimado

| Fase | Contenido | Repo | Esfuerzo aproximado |
|---|---|---|---|
| 0 | Dos repos, código copiado, CI | Core + Pro | 1 sesión |
| 1 | Núcleo común + equivalencia + demo | Core | 2–3 sesiones |
| 2 | Varios equipos sin servidor + correlación | Pro (y exportación en Core) | 2 sesiones |
| R | Postura, Defender, ransomware, respaldos, instaladores; fin de soporte, alertas y reporte mensual | Core + Pro | 6–8 sesiones |
| 3 | Agente y servidor central | Core (agente) + Pro (servidor) | 3–4 sesiones |
| 4 | Panel, usuarios, bitácora, alertas, retención | Pro | 3–4 sesiones |
| 5 | Móviles (adb y MDM) | Core (adb) + Pro (MDM) | 2–3 sesiones |
| 6 | Instaladores, Docker, documentación | Core + Pro | 2–3 sesiones |

La fase 1 ya da un **PADRINO Core** público y útil en cualquier equipo. La fase 2 es el primer valor de
**Pro** sin montar servidor; la 3 y la 4 lo convierten en producto, y la 5 y la 6 lo preparan para
venderse.
