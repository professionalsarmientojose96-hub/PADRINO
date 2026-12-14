"""Formato único de evento para Windows y Linux.

Todo lo que lee PADRINO (Visor de eventos, journal, archivos de /var/log o un
JSON exportado) se convierte en un diccionario con estas llaves:

    fecha        datetime sin zona horaria, a segundos
    plataforma   "windows" o "linux"
    equipo       nombre del equipo ("" si no se sabe)
    log          "System", "Security"... en Windows; "journal", "auth"... en Linux
    nivel        uno de NIVELES (en español)
    fuente       quién escribió el evento (proveedor en Windows, programa en Linux)
    event_id     número del evento; en Linux siempre 0
    mensaje      texto legible
    datos        lista de textos crudos (StringInserts de Windows); [] en Linux
    campos       diccionario de extras (unidad, PID, arranque... del journal); {} en Windows

`datos` y `campos` pueden traer usuarios, IPs y rutas sin anonimizar: las
reglas los usan, pero no se exportan (ver `a_json`).

Se usa un diccionario y no una clase para no cambiar el código heredado de
AWELA y AWELO, que ya trabaja con diccionarios.
"""

from datetime import datetime

PLATAFORMAS = ("windows", "linux")

# Del más grave al menos grave (prioridades de syslog en Linux; tipos de evento en Windows)
NIVELES_GRAVEDAD = ("critico", "error", "advertencia", "info", "depuracion")
# Solo Windows: resultado de una auditoría del log Security (no es una gravedad)
NIVELES_AUDITORIA = ("auditoria_exito", "auditoria_fallo")
NIVELES = NIVELES_GRAVEDAD + NIVELES_AUDITORIA

CAMPOS = ("fecha", "plataforma", "equipo", "log", "nivel", "fuente",
          "event_id", "mensaje", "datos", "campos")
# Lo que se puede exportar sin anonimizar campos crudos
CAMPOS_PUBLICOS = CAMPOS[:-2]

# Para adivinar la plataforma de eventos viejos que no la traen
_LOGS_WINDOWS = {"system", "application", "security", "setup", "forwardedevents",
                 "defender", "firewall", "powershell"}   # los tres últimos: padrino.windows.canales
_LOGS_LINUX = {"journal", "auth", "syslog", "kern"}


class EventoInvalido(ValueError):
    """El evento no se puede convertir al formato único."""


def plataforma_de_log(log):
    """Plataforma que corresponde a un nombre de log, o None si no se reconoce."""
    nombre = str(log or "").strip().lower()
    if nombre in _LOGS_WINDOWS or nombre.startswith("microsoft-windows-"):
        return "windows"
    if nombre in _LOGS_LINUX or nombre.startswith("/var/log/"):
        return "linux"
    return None


def _fecha(valor):
    if isinstance(valor, datetime):
        fecha = valor
    elif isinstance(valor, str):
        try:
            fecha = datetime.fromisoformat(valor.strip())
        except ValueError as e:
            raise EventoInvalido(f"fecha no válida: {valor!r}") from e
    else:
        raise EventoInvalido(f"fecha no válida: {valor!r}")
    if fecha.tzinfo is not None:
        # Los lectores dan hora local sin zona; se convierte a hora local para compararlas
        fecha = fecha.astimezone().replace(tzinfo=None)
    return fecha.replace(microsecond=0)


def _event_id(valor):
    try:
        return int(valor or 0)
    except (TypeError, ValueError) as e:
        raise EventoInvalido(f"event_id no válido: {valor!r}") from e


def normalizar(evento, plataforma=None):
    """Regresa una copia de `evento` en el formato único.

    Acepta los diccionarios de AWELA (sin "plataforma" ni "campos"), los de
    AWELO y los de un JSON exportado (fecha como texto ISO, sin "datos").

    Args:
        evento: diccionario con al menos "fecha" y "log".
        plataforma: "windows" o "linux"; si no se da, se toma del evento o se
            deduce del nombre del log.

    Raises:
        EventoInvalido: si falta la fecha o el log, o la plataforma o el nivel
            no son válidos.
    """
    if not isinstance(evento, dict):
        raise EventoInvalido(f"se esperaba un diccionario, llegó {type(evento).__name__}")
    for llave in ("fecha", "log"):
        if not evento.get(llave):
            raise EventoInvalido(f"falta '{llave}'")

    plataforma = plataforma or evento.get("plataforma") or plataforma_de_log(evento["log"])
    if plataforma not in PLATAFORMAS:
        raise EventoInvalido(f"plataforma desconocida para el log {evento['log']!r}: {plataforma!r}")

    nivel = evento.get("nivel") or "info"
    if nivel not in NIVELES:
        raise EventoInvalido(f"nivel desconocido: {nivel!r}")
    if nivel in NIVELES_AUDITORIA and plataforma != "windows":
        raise EventoInvalido(f"el nivel {nivel!r} solo existe en Windows")

    return {
        "fecha": _fecha(evento["fecha"]),
        "plataforma": plataforma,
        "equipo": str(evento.get("equipo") or ""),
        "log": str(evento["log"]),
        "nivel": nivel,
        "fuente": str(evento.get("fuente") or ""),
        "event_id": _event_id(evento.get("event_id")),
        "mensaje": str(evento.get("mensaje") or "").strip(),
        "datos": ["" if d is None else str(d) for d in (evento.get("datos") or [])],
        "campos": dict(evento.get("campos") or {}),
    }


def desde_awela(evento):
    """Evento de AWELA (`padrino.windows`) al formato único."""
    return normalizar(evento, "windows")


def desde_awelo(evento):
    """Evento de AWELO (`padrino.linux`) al formato único."""
    return normalizar(evento, "linux")


def a_json(evento, incluir_crudos=False):
    """Diccionario listo para `json.dumps`: fecha en ISO 8601.

    Por omisión deja fuera `datos` y `campos` (pueden traer usuarios, IPs y
    rutas sin anonimizar), igual que la exportación de AWELA y AWELO.
    """
    campos = CAMPOS if incluir_crudos else CAMPOS_PUBLICOS
    resultado = {c: evento[c] for c in campos}
    resultado["fecha"] = evento["fecha"].isoformat()
    return resultado


def desde_json(lista, plataforma=None):
    """Lista de diccionarios de un JSON → eventos, del más reciente al más antiguo."""
    if not isinstance(lista, list):
        raise EventoInvalido("el archivo debe contener una lista de eventos")
    eventos = [normalizar(e, plataforma) for e in lista]
    eventos.sort(key=lambda e: e["fecha"], reverse=True)
    return eventos
