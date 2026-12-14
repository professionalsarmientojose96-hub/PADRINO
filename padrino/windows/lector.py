"""Lectura de eventos del Visor de eventos de Windows con pywin32.

Cada evento se convierte en un diccionario con las mismas llaves, para que el
resto del programa (filtros, reglas, exportación) no dependa de pywin32:

    {"fecha", "log", "nivel", "fuente", "event_id", "equipo", "mensaje", "datos"}

"datos" son los campos crudos del evento (StringInserts) en su posición original;
las reglas de seguridad los usan porque no dependen del idioma del sistema.
No se exportan: pueden traer usuarios, IPs y rutas sin anonimizar.
"""

import ctypes
from datetime import datetime

import pywintypes
import win32evtlog
import win32evtlogutil

from padrino.windows import canales
from padrino.windows.canales import CANALES

LOGS_CLASICOS = ("System", "Application", "Security")
# Los clásicos con la API de siempre; Defender, Firewall y PowerShell con EvtQuery (canales.py)
LOGS_DISPONIBLES = LOGS_CLASICOS + tuple(CANALES)

# Tipo de evento de Windows → nombre en español
NIVELES = {
    win32evtlog.EVENTLOG_ERROR_TYPE: "error",
    win32evtlog.EVENTLOG_WARNING_TYPE: "advertencia",
    win32evtlog.EVENTLOG_INFORMATION_TYPE: "info",
    win32evtlog.EVENTLOG_AUDIT_SUCCESS: "auditoria_exito",
    win32evtlog.EVENTLOG_AUDIT_FAILURE: "auditoria_fallo",
}

# Códigos de error de Windows que significan "no tienes permiso"
ERRORES_DE_PERMISO = {
    5,     # ERROR_ACCESS_DENIED
    1314,  # ERROR_PRIVILEGE_NOT_HELD (típico al abrir Security sin admin)
}

# Lo que regresa SafeFormatMessage cuando no encuentra la descripción del evento
_SIN_DESCRIPCION = "<The description for Event ID"


def es_administrador():
    """True si el proceso corre con permisos de administrador (necesarios para Security)."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


class LogSinPermiso(Exception):
    """El log existe pero el usuario actual no puede leerlo (p. ej. Security sin admin)."""


def leer_eventos(log, maximo=1000, desde=None, servidor=None):
    """Lee hasta `maximo` eventos de `log`, del más reciente al más antiguo.

    ReadEventLog() no recibe "cuántos eventos leer": cada llamada regresa un
    bloque (unas decenas de eventos). Por eso se lee en un ciclo hasta juntar
    `maximo` eventos, llegar a uno más antiguo que `desde` o acabar el log.

    Args:
        log: "System", "Application", "Security" o un canal moderno ("Defender"...).
        maximo: cuántos eventos como máximo.
        desde: datetime; si se da, se deja de leer al llegar a eventos más antiguos.
        servidor: nombre o IP de un equipo remoto; None = este equipo.

    Raises:
        LogSinPermiso: si Windows niega el acceso al log.
    """
    if log in CANALES:
        if servidor:
            raise ValueError(f"{log} solo se lee en este equipo, no en uno remoto")
        return canales.leer(log, maximo=maximo, desde=desde, sin_permiso=LogSinPermiso)
    try:
        handle = win32evtlog.OpenEventLog(servidor, log)
    except pywintypes.error as e:
        if e.winerror in ERRORES_DE_PERMISO:
            raise LogSinPermiso(log) from e
        raise

    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    eventos = []
    try:
        while len(eventos) < maximo:
            try:
                lote = win32evtlog.ReadEventLog(handle, flags, 0)
            except pywintypes.error as e:
                if e.winerror in ERRORES_DE_PERMISO:
                    raise LogSinPermiso(log) from e
                raise
            if not lote:  # se acabó el log
                break
            for ev in lote:
                evento = a_diccionario(ev, log)
                if desde is not None and evento["fecha"] < desde:
                    return eventos  # al leer hacia atrás, todo lo que sigue es más viejo
                eventos.append(evento)
                if len(eventos) >= maximo:
                    break
    finally:
        # Siempre se cierra, aunque haya error, para no dejar el log bloqueado
        win32evtlog.CloseEventLog(handle)
    return eventos


def a_diccionario(ev, log):
    """Convierte un evento de pywin32 en un diccionario simple."""
    # StringInserts son los "fragmentos" del mensaje; puede venir como None
    datos = [s or "" for s in (ev.StringInserts or [])]
    fragmentos = [s for s in datos if s]

    # Mensaje completo, como lo muestra el Visor de eventos
    try:
        mensaje = win32evtlogutil.SafeFormatMessage(ev, log) or ""
    except Exception:  # noqa: BLE001 — algunas fuentes tienen DLLs rotas o ausentes
        mensaje = ""
    if not mensaje.strip() or mensaje.startswith(_SIN_DESCRIPCION):
        mensaje = " | ".join(fragmentos)

    t = ev.TimeGenerated
    return {
        "fecha": datetime(t.year, t.month, t.day, t.hour, t.minute, t.second),
        "log": log,
        "nivel": NIVELES.get(ev.EventType, "info"),  # tipo 0 = información
        "fuente": ev.SourceName,
        "event_id": ev.EventID & 0xFFFF,  # los bits altos son banderas, no parte del ID
        "equipo": ev.ComputerName,
        "mensaje": mensaje.strip(),
        "datos": datos,
    }
