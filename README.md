# PADRINO — Platform Audit, Detection & Response for Infrastructure, Nodes & Operations

[![CI](https://github.com/professionalsarmientojose96-hub/PADRINO/actions/workflows/ci.yml/badge.svg)](https://github.com/professionalsarmientojose96-hub/PADRINO/actions/workflows/ci.yml)
[![Licencia: MIT](https://img.shields.io/badge/licencia-MIT-0f766e)](LICENSE)
[![Versión](https://img.shields.io/badge/versi%C3%B3n-0.0.1%20(fase%200)-6d28d9)](PLAN_DE_MEJORA.md)

*El padrino de la familia: cuida a todos tus equipos, Windows y Linux.*

**PADRINO Core** es la parte abierta de PADRINO: lo que corre en **cada equipo**. Lee los registros de
Windows y de Linux, detecta problemas de salud y actividad sospechosa, y los explica en español con un
reporte claro. Es la evolución de dos herramientas que ya existen:

| Herramienta | Plataforma | Estado |
|---|---|---|
| [AWELA](https://github.com/professionalsarmientojose96-hub/Advanced_Windows_Event_Log_Analyzer) — *Advanced Windows Event Log Analyzer* | Windows | 4.0 LTS |
| [AWELO](https://github.com/professionalsarmientojose96-hub/AWELO) — *A Watchful Eye on Linux Operations* | Linux | 4.0 LTS |
| **PADRINO Core** | Windows + Linux | En desarrollo (fase 0) |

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

## Estado: fase 0

El código de AWELA 4.0.0 y de AWELO 4.0.0 ya vive aquí, **sin cambios de comportamiento**, con sus
178 tests pasando en Windows y en Linux. La fase 1 lo une en un núcleo común con un solo comando
`padrino`. Ver [PLAN_DE_MEJORA.md](PLAN_DE_MEJORA.md).

| Carpeta | Viene de |
|---|---|
| `padrino/windows/` | AWELA 4.0.0 (`winlogs/` y `main.py` → `cli.py`) |
| `padrino/linux/` | AWELO 4.0.0 (`awelo/` y `main.py` → `cli.py`) |
| `tests/windows/`, `tests/linux/` | Los tests de cada una |
| `datos/windows/`, `datos/linux/` | Sus eventos de ejemplo **sintéticos** y sus generadores |

## Uso (fase 0)

Requisitos: Python 3.10 o superior. En Windows, además, `pywin32` (`pip install -r requirements.txt`).

```bash
# Windows: Visor de eventos (para Security, terminal como administrador)
python -m padrino.windows.cli salud --dias 30
python -m padrino.windows.cli reporte --abrir

# Linux: journald y /var/log (para la seguridad completa, sudo o grupo adm)
python3 -m padrino.linux.cli salud --dias 30
sudo python3 -m padrino.linux.cli seguridad --dias 7

# Demo en cualquier sistema, con datos sintéticos
python -m padrino.windows.cli reporte --desde-archivo datos/windows/eventos_ejemplo.json
python -m padrino.linux.cli reporte --desde-archivo datos/linux/eventos_ejemplo.json
```

En esta fase los reportes todavía muestran la identidad de AWELA y AWELO; la de PADRINO llega en la fase 1.

## Privacidad

- Nunca se suben registros reales: `salidas/` y las exportaciones están en `.gitignore`.
- Exportaciones y reportes **anonimizados por defecto**.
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
