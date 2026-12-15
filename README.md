# PADRINO — Platform Audit, Detection & Response for Infrastructure, Nodes & Operations

[![CI](https://github.com/professionalsarmientojose96-hub/PADRINO/actions/workflows/ci.yml/badge.svg)](https://github.com/professionalsarmientojose96-hub/PADRINO/actions/workflows/ci.yml)
[![Licencia: MIT](https://img.shields.io/badge/licencia-MIT-0f766e)](LICENSE)
[![Versión](https://img.shields.io/badge/versi%C3%B3n-0.2.0-6d28d9)](PLAN_DE_MEJORA.md)

*El padrino de la familia: cuida a todos tus equipos, Windows y Linux.*

**[Ver la demo](https://professionalsarmientojose96-hub.github.io/PADRINO/)**: el reporte de un equipo
Windows y de un servidor Linux, y el reporte de una flota de 6 equipos con PADRINO Pro, todo con datos
sintéticos.

**PADRINO Core** es la parte abierta de PADRINO: lo que corre en **cada equipo**. Lee los registros de
Windows y de Linux, detecta problemas de salud y actividad sospechosa, y los explica en español con un
reporte claro. Es la evolución de dos herramientas que ya existen:

| Herramienta | Plataforma | Estado |
|---|---|---|
| [AWELA](https://github.com/professionalsarmientojose96-hub/Advanced_Windows_Event_Log_Analyzer) — *Advanced Windows Event Log Analyzer* | Windows | 4.0 LTS |
| [AWELO](https://github.com/professionalsarmientojose96-hub/AWELO) — *A Watchful Eye on Linux Operations* | Linux | 4.0 LTS |
| **PADRINO Core** | Windows + Linux | 0.2.0 (en desarrollo) |

## Open core

| **PADRINO Core** (este repo, licencia MIT) | **PADRINO Pro** (comercial) |
|---|---|
| Lectores de Windows y Linux, reglas de salud y seguridad | Varios equipos en un solo reporte |
| Anonimización, exportación y reporte de **un** equipo | **Correlación entre equipos** (la misma IP atacando a varios) |
| **Agente** y el formato exacto de lo que envía | Servidor central, historial, panel, usuarios y bitácora |
| Auditor de Android por `adb` | Alertas, reportes programados, conectores con MDM |

El agente es abierto a propósito: corre con permisos altos en tus equipos, así que puedes comprobar que
**los registros no salen del equipo** y al servidor solo van hallazgos y resúmenes.

¿Te interesa PADRINO Pro para tu empresa? Escríbeme a
**[professional.sarmientojose96@gmail.com](mailto:professional.sarmientojose96@gmail.com)**.

## Estado: 0.2.0 (fase 2 cerrada)

El código de AWELA 4.0.0 y de AWELO 4.0.0 vive aquí y se está uniendo en un **núcleo común**: un solo
formato de evento, un solo motor de reglas, un catálogo único de hallazgos, una sola anonimización y
un solo reporte con identidad de PADRINO. Los hallazgos de los eventos de ejemplo son **los mismos que
daban AWELA y AWELO** (comprobado campo por campo); el único cambio de nombre es `ntfs_danado` →
`fs_danado`. Ya hay un solo comando, `padrino`, que funciona en Windows y en Linux con el mismo código
(desde la versión `0.1.0`).

Desde la `0.2.0`, `padrino analizar` guarda el análisis de un equipo (hallazgos y resumen, **sin los
eventos**) para unir varios equipos, y `padrino inventario` lista el software instalado (también
dentro del análisis, con `--inventario`); el formato está en [docs/protocolo.md](docs/protocolo.md).
Ver [PLAN_DE_MEJORA.md](PLAN_DE_MEJORA.md).

| Carpeta | Qué hay |
|---|---|
| `padrino/nucleo/` | Lo común: `evento.py`, `reglas.py`, `catalogo.py`, `anonimizar.py`, `analisis.py`, `inventario.py` y `reporte/` |
| `padrino/windows/` | Lector y reglas de AWELA 4.0.0 (`winlogs/` y `main.py` → `cli.py`); `inventario.py` lee el registro |
| `padrino/linux/` | Lectores, arranques, registros y reglas de AWELO 4.0.0 (`awelo/` y `main.py` → `cli.py`); `inventario.py` lee dpkg o rpm |
| `padrino/main.py` | El comando `padrino`: detecta la plataforma y usa el CLI que corresponde |
| `tests/` | 396 tests, incluidas las **pruebas de equivalencia** contra el código original de AWELA y AWELO 4.0.0 |
| `datos/windows/`, `datos/linux/` | Eventos de ejemplo **sintéticos** y sus generadores |
| `demo/` | La demo de GitHub Pages: portada, un reporte por plataforma y la vitrina de Pro (`flota.html`, generada en Pro con una flota sintética y subida ya hecha) (`python demo/generar.py _site`) |
| `docs/protocolo.md` | Qué lleva el análisis de un equipo y qué nunca lleva |

## Uso

Requisitos: Python 3.10 o superior. En Windows, además, `pywin32` (`pip install -r requirements.txt`).

Un solo comando para los dos sistemas: `padrino` detecta si está en Windows o en Linux. Sin instalar
nada, desde la carpeta del repo, es `python -m padrino` (`python3` en Linux); con `pip install .` queda
el comando `padrino`.

```bash
# En cualquiera de los dos sistemas
python -m padrino salud --dias 30
python -m padrino reporte --abrir

# Seguridad: en Windows, terminal como administrador; en Linux, sudo o grupo adm
sudo python3 -m padrino seguridad --dias 7

# Demo en cualquier sistema, con datos sintéticos (la plataforma sale del archivo)
python -m padrino reporte --desde-archivo datos/windows/eventos_ejemplo.json
python -m padrino reporte --desde-archivo datos/linux/eventos_ejemplo.json

# Análisis del equipo en JSON (hallazgos y resumen, sin eventos), para unir varios equipos
python -m padrino analizar
python -m padrino analizar --anonimizar          # para compartirlo fuera de la empresa
python -m padrino analizar --inventario          # y con el software instalado
python -m padrino seguridad --horario "L-V 8-19" # y la actividad fuera del horario de la empresa
python -m padrino postura --respaldo "\\NAS\respaldos" # y qué tan reciente es el último respaldo

# Software instalado: nombre, versión y editor (registro en Windows; dpkg o rpm en Linux)
python -m padrino inventario
python -m padrino inventario --salida salidas/inventario.csv

# Opciones propias de cada sistema
python -m padrino --plataforma windows --help     # --log System, --id 41, --servidor...
python -m padrino --plataforma linux --help       # --origen journald, --unidad ssh, --prioridad...
```

Los comandos son los mismos en los dos sistemas (`eventos`, `salud`, `seguridad`, `reporte`,
`analizar`, `inventario`); las
opciones de lectura son propias de cada uno porque sus registros son distintos. El reporte tiene la
identidad de PADRINO y marca la plataforma de cada hallazgo.

## Privacidad

- Nunca se suben registros reales: `salidas/` y las exportaciones están en `.gitignore`.
- Exportaciones y reportes **anonimizados por defecto**: usuarios (también en los objetos de cada
  hallazgo, como "ana desde IP_1"), equipos, IPs, SIDs, rutas y correos.
- El análisis de `padrino analizar` va **sin anonimizar** por defecto porque es para la flota de la
  propia empresa: ahí la misma IP en dos equipos tiene que verse como la misma. Nunca lleva eventos;
  con `--anonimizar` sale listo para compartir. Ver [docs/protocolo.md](docs/protocolo.md).
- La demo y los tests usan solo eventos sintéticos, con IPs de documentación.
- Todo texto que viene de los registros se escapa en el reporte HTML.
- Úsalo solo en equipos propios o que administres con permiso.

## Desarrollo

```bash
python -m pip install -r requirements-dev.txt
python -m pytest                     # 178 tests (53 de Windows + 125 de Linux), sin pywin32
```

La integración continua corre los tests en Ubuntu (Python 3.10 y 3.14), Windows, Debian y Fedora, lee
los registros reales de los servidores de GitHub y comprueba que el paquete se instala con pip.

## Licencia

[MIT](LICENSE) — PADRINO Core. PADRINO Pro tiene licencia comercial aparte.
