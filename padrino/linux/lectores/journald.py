"""Lector de journald: ejecuta `journalctl -o json` y normaliza cada entrada.

journalctl escribe una entrada JSON por línea. Se pide en orden inverso
(--reverse), así los eventos salen del más reciente al más antiguo, igual que
en AWELA, y `-n` limita cuántos se leen.

Sin permisos (ni root ni grupo adm/systemd-journal), journalctl no falla:
solo muestra los mensajes del propio usuario. Por eso cli.py revisa
`tiene_permisos()` antes de leer y avisa.
"""

import json
import shutil
import subprocess
from datetime import datetime

from . import NIVELES, LectorNoDisponible, LogSinPermiso, tiene_permisos  # noqa: F401

LOGS_DISPONIBLES = ("journal",)

# Prioridad syslog (0 = emerg ... 7 = debug) → nivel en español
_NIVEL_POR_PRIORIDAD = {
    0: "critico", 1: "critico", 2: "critico",
    3: "error",
    4: "advertencia",
    5: "info", 6: "info",
    7: "depuracion",
}


def disponible():
    return shutil.which("journalctl") is not None


def prioridad_de(nivel):
    """Prioridad syslog más alta (menos grave) que corresponde a un nivel: "error" → 3."""
    return max(p for p, n in _NIVEL_POR_PRIORIDAD.items() if n == nivel)


def comando(maximo, desde=None, nivel=None, unidades=None, identificadores=None):
    """Argumentos de journalctl para leer `maximo` entradas desde `desde`.

    Filtrar en journalctl (-p, -u) es mucho más rápido que leer todo y filtrar
    después: con `nivel="error"` solo llegan los mensajes de prioridad 0 a 3.
    """
    args = ["journalctl", "-o", "json", "--no-pager", "--reverse", "-n", str(maximo)]
    if desde is not None:
        args += ["--since", desde.strftime("%Y-%m-%d %H:%M:%S")]
    if nivel:
        args += ["-p", str(prioridad_de(nivel))]
    for unidad in unidades or ():
        args += ["-u", unidad]
    for identificador in identificadores or ():    # varios -t: cualquiera de ellos
        args += ["-t", identificador]
    return args


def leer_eventos(log="journal", maximo=1000, desde=None, servidor=None, nivel=None,
                 unidades=None, identificadores=None, ejecutar=subprocess.run):
    """Lee hasta `maximo` entradas del journal, de la más reciente a la más antigua.

    Args:
        log: solo "journal" (se acepta por compatibilidad con la interfaz común).
        servidor: no se usa (leer otros equipos queda para PADRINO).
        nivel: solo eventos de este nivel o más graves ("error" = crítico + error).
        unidades: solo estas unidades de systemd (p. ej. ["ssh.service"]).
        identificadores: solo los mensajes de estos programas (SYSLOG_IDENTIFIER).
        ejecutar: función para correr el comando; los tests la reemplazan.

    Raises:
        LectorNoDisponible: si no existe journalctl.
        LogSinPermiso: si journalctl no pudo abrir ningún archivo del journal.
    """
    if not disponible():
        raise LectorNoDisponible("journalctl no está instalado en este sistema")
    resultado = ejecutar(comando(maximo, desde, nivel, unidades, identificadores), capture_output=True, text=True,
                         encoding="utf-8", errors="replace")
    if resultado.returncode != 0 and not resultado.stdout.strip():
        error = (resultado.stderr or "").strip()
        if "permission" in error.lower() or "insufficient" in error.lower():
            raise LogSinPermiso(log)
        raise RuntimeError(error or f"journalctl terminó con código {resultado.returncode}")
    return eventos_desde_json(resultado.stdout.splitlines())


def eventos_desde_json(lineas):
    """Convierte líneas JSON de journalctl en eventos; ignora líneas dañadas."""
    eventos = []
    for linea in lineas:
        linea = linea.strip()
        if not linea:
            continue
        try:
            eventos.append(a_diccionario(json.loads(linea)))
        except (ValueError, TypeError, OverflowError):
            continue
    return eventos


def _mensaje(valor):
    """MESSAGE llega como texto o, si no es UTF-8 válido, como lista de bytes."""
    if valor is None:
        return ""
    if isinstance(valor, list):
        try:
            return bytes(valor).decode("utf-8", errors="replace")
        except (ValueError, TypeError):
            return ""
    return str(valor)


def _prioridad(valor):
    try:
        prioridad = int(valor)
    except (TypeError, ValueError):
        return 6
    return prioridad if prioridad in _NIVEL_POR_PRIORIDAD else 6


def a_diccionario(entrada):
    """Convierte una entrada del journal al formato común de eventos."""
    microsegundos = int(entrada.get("__REALTIME_TIMESTAMP") or 0)
    fecha = datetime.fromtimestamp(microsegundos / 1_000_000).replace(microsecond=0)
    prioridad = _prioridad(entrada.get("PRIORITY"))

    fuente = (entrada.get("SYSLOG_IDENTIFIER")
              or ("kernel" if entrada.get("_TRANSPORT") == "kernel" else "")
              or entrada.get("_COMM")
              or entrada.get("_SYSTEMD_UNIT")
              or "desconocido")

    return {
        "fecha": fecha,
        "plataforma": "linux",
        "log": "journal",
        "nivel": _NIVEL_POR_PRIORIDAD[prioridad],
        "fuente": str(fuente),
        "event_id": 0,
        "equipo": entrada.get("_HOSTNAME", ""),
        "mensaje": _mensaje(entrada.get("MESSAGE")).strip(),
        "datos": [],
        "campos": {
            "unidad": entrada.get("_SYSTEMD_UNIT") or entrada.get("UNIT") or "",
            "pid": entrada.get("_PID", ""),
            "uid": entrada.get("_UID", ""),
            "arranque": entrada.get("_BOOT_ID", ""),
            "transporte": entrada.get("_TRANSPORT", ""),
            "prioridad": prioridad,
        },
    }
