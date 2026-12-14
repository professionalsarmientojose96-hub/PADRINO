"""Canales modernos del Visor de eventos (tarea R.1): Defender, Firewall y PowerShell.

La API clásica que usa `lector.py` (OpenEventLog/ReadEventLog) solo abre los logs
clásicos: System, Application y Security. Los canales de "Registros de aplicaciones y
servicios" (Microsoft-Windows-.../Operational) se leen con la API nueva (EvtQuery), que
devuelve cada evento en XML. Los tres de aquí se leen **sin administrador**.

El evento queda con el mismo formato que los demás (padrino.nucleo.evento) y además:

- `datos`: los valores de <EventData>, en su orden, como los StringInserts clásicos.
- `campos`: los mismos valores por nombre ("Threat Name", "Action Name"...). Las reglas
  usan los nombres porque no cambian con el idioma de Windows.

El log del evento es el alias corto (Defender, Firewall, PowerShell), no la ruta del canal.
La conversión de XML (`de_xml`) es pura y se prueba en cualquier sistema; solo `leer`
necesita pywin32.
"""

import xml.etree.ElementTree as ET
from datetime import datetime, timezone

CANALES = {
    "Defender": "Microsoft-Windows-Windows Defender/Operational",
    "Firewall": "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "PowerShell": "Microsoft-Windows-PowerShell/Operational",
}

# Nivel del evento (System/Level) → nivel de PADRINO. 0 = "LogAlways", que es informativo.
NIVELES = {"0": "info", "1": "critico", "2": "error", "3": "advertencia", "4": "info", "5": "depuracion"}

_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
_LOTE = 100

# Errores de Windows al abrir un canal
_SIN_PERMISO = {5, 1314}
_NO_EXISTE = 15007    # ERROR_EVT_CHANNEL_NOT_FOUND (p. ej. un Windows sin Defender)


class CanalNoDisponible(Exception):
    """El canal no existe en este equipo."""


def _fecha_local(system_time):
    """'2026-06-29T01:32:02.6872040Z' (UTC) → datetime local sin zona, a segundos.

    Los logs clásicos ya vienen en hora local; así las dos lecturas se pueden comparar.
    """
    texto = (system_time or "").strip().rstrip("Z")
    if "." in texto:
        base, fraccion = texto.split(".", 1)
        texto = f"{base}.{fraccion[:6]}"
    fecha = datetime.fromisoformat(texto).replace(tzinfo=timezone.utc)
    return fecha.astimezone().replace(tzinfo=None, microsecond=0)


def de_xml(xml, log, mensaje=""):
    """Un evento de PADRINO a partir del XML que entrega EvtRender."""
    raiz = ET.fromstring(xml)
    sistema = raiz.find("e:System", _NS)

    def texto(etiqueta):
        nodo = sistema.find(f"e:{etiqueta}", _NS)
        return (nodo.text or "").strip() if nodo is not None else ""

    proveedor = sistema.find("e:Provider", _NS)
    creado = sistema.find("e:TimeCreated", _NS)
    datos, campos = [], {}
    for i, d in enumerate(raiz.findall("e:EventData/e:Data", _NS)):
        valor = (d.text or "").strip()
        datos.append(valor)
        campos[d.get("Name") or str(i)] = valor
    return {
        "fecha": _fecha_local(creado.get("SystemTime") if creado is not None else ""),
        "plataforma": "windows",
        "equipo": texto("Computer"),
        "log": log,
        "nivel": NIVELES.get(texto("Level"), "info"),
        "fuente": proveedor.get("Name", "") if proveedor is not None else "",
        "event_id": int(texto("EventID") or 0) & 0xFFFF,
        "mensaje": (mensaje or "").strip() or " | ".join(v for v in datos if v),
        "datos": datos,
        "campos": campos,
    }


def consulta_desde(desde):
    """XPath que deja solo los eventos desde `desde` (hora local); None = todos."""
    if desde is None:
        return None
    utc = desde.astimezone(timezone.utc) if desde.tzinfo else desde.astimezone().astimezone(timezone.utc)
    return f"*[System[TimeCreated[@SystemTime>='{utc.strftime('%Y-%m-%dT%H:%M:%S.000Z')}']]]"


def leer(log, maximo=1000, desde=None, sin_permiso=PermissionError):
    """Lee hasta `maximo` eventos del canal `log` (un alias de CANALES), del más reciente
    al más antiguo. `sin_permiso` es la excepción que se lanza si Windows niega el acceso
    (el lector le pasa la suya, LogSinPermiso)."""
    import pywintypes
    import win32evtlog

    try:
        consulta = win32evtlog.EvtQuery(
            CANALES[log], win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
            consulta_desde(desde), None)
    except pywintypes.error as e:
        if e.winerror in _SIN_PERMISO:
            raise sin_permiso(log) from e
        if e.winerror == _NO_EXISTE:
            raise CanalNoDisponible(f"{log}: el canal no existe en este equipo") from e
        raise

    metadatos = {}

    def mensaje_de(evento, proveedor):
        try:
            if proveedor not in metadatos:
                metadatos[proveedor] = win32evtlog.EvtOpenPublisherMetadata(proveedor)
            return win32evtlog.EvtFormatMessage(metadatos[proveedor], evento,
                                                win32evtlog.EvtFormatMessageEvent)
        except pywintypes.error:
            return ""   # proveedor sin mensajes instalados: se arma con los datos

    eventos = []
    while len(eventos) < maximo:
        lote = win32evtlog.EvtNext(consulta, min(_LOTE, maximo - len(eventos)))
        if not lote:
            break
        for evento in lote:
            xml = win32evtlog.EvtRender(evento, win32evtlog.EvtRenderEventXml)
            proveedor = ET.fromstring(xml).find("e:System/e:Provider", _NS)
            nombre = proveedor.get("Name", "") if proveedor is not None else ""
            eventos.append(de_xml(xml, log, mensaje_de(evento, nombre)))
    return eventos
