"""Lector de archivos de log clásicos (respaldo cuando no hay journald).

Lee los archivos de /var/log que escribe rsyslog, incluidos los rotados
(auth.log.1, auth.log.2.gz...). Entiende los dos formatos más comunes:

    Dec  3 23:13:48 equipo sshd[123]: mensaje                      (clásico)
    2026-12-03T23:13:48.123456-06:00 equipo sshd[123]: mensaje     (ISO 8601)

El formato clásico no trae el año: se deduce de la fecha de modificación del
archivo (si la fecha resultante quedara en el futuro, es del año anterior).
Tampoco trae la prioridad, así que todos los eventos quedan con nivel "info";
las reglas de la fase 2 identifican los problemas por el texto.
"""

import gzip
import re
from datetime import datetime, timedelta
from pathlib import Path

from . import LogSinPermiso, tiene_permisos  # noqa: F401

# Nombre del log → archivos posibles (Debian/Ubuntu primero, RHEL/Fedora después)
ARCHIVOS = {
    "auth": ("/var/log/auth.log", "/var/log/secure"),
    "syslog": ("/var/log/syslog", "/var/log/messages"),
    "kern": ("/var/log/kern.log",),
}
LOGS_DISPONIBLES = tuple(ARCHIVOS)

_MESES = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}

_RE_CLASICO = re.compile(
    r"^(?P<mes>[A-Z][a-z]{2})\s+(?P<dia>\d{1,2}) (?P<hora>\d{2}):(?P<min>\d{2}):(?P<seg>\d{2}) "
    r"(?P<equipo>\S+) (?P<prog>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)$")
_RE_ISO = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) "
    r"(?P<equipo>\S+) (?P<prog>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)$")
# El kernel antepone los segundos desde el arranque: "[  12.345678] "
_RE_TIEMPO_KERNEL = re.compile(r"^\[\s*\d+\.\d+\]\s*")


def archivos_de(base, raiz="/"):
    """El archivo y sus rotados, del más nuevo al más viejo: auth.log, auth.log.1, auth.log.2.gz..."""
    ruta = Path(raiz) / base.lstrip("/")
    if not ruta.parent.is_dir():
        return []
    patron = re.compile(rf"^{re.escape(ruta.name)}(?:\.(\d+))?(?:\.gz)?$")
    encontrados = []
    for candidato in ruta.parent.iterdir():
        m = patron.match(candidato.name)
        if m and candidato.is_file():
            encontrados.append((int(m.group(1) or 0), candidato))
    return [p for _, p in sorted(encontrados)]


def _fecha_iso(texto):
    texto = texto.replace("Z", "+00:00")
    # Python 3.10 solo acepta 3 o 6 decimales: se normalizan a 6
    texto = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], texto)
    if re.search(r"[+-]\d{4}$", texto):
        texto = texto[:-2] + ":" + texto[-2:]
    fecha = datetime.fromisoformat(texto)
    if fecha.tzinfo is not None:
        fecha = fecha.astimezone().replace(tzinfo=None)   # a hora local
    return fecha.replace(microsecond=0)


def interpretar_linea(linea, log, referencia):
    """Convierte una línea en evento, o None si no tiene un formato conocido.

    Args:
        referencia: fecha de modificación del archivo (para deducir el año).
    """
    linea = linea.rstrip("\n")
    m = _RE_ISO.match(linea)
    if m:
        try:
            fecha = _fecha_iso(m.group("iso"))
        except ValueError:
            return None
    else:
        m = _RE_CLASICO.match(linea)
        if not m or m.group("mes") not in _MESES:
            return None
        try:
            fecha = datetime(referencia.year, _MESES[m.group("mes")], int(m.group("dia")),
                             int(m.group("hora")), int(m.group("min")), int(m.group("seg")))
        except ValueError:          # p. ej. 29 de febrero en un año que no es bisiesto
            return None
        if fecha > referencia + timedelta(days=1):
            fecha = fecha.replace(year=fecha.year - 1)

    mensaje = m.group("msg")
    if m.group("prog") == "kernel":
        mensaje = _RE_TIEMPO_KERNEL.sub("", mensaje)
    return {
        "fecha": fecha,
        "plataforma": "linux",
        "log": log,
        "nivel": "info",
        "fuente": m.group("prog"),
        "event_id": 0,
        "equipo": m.group("equipo"),
        "mensaje": mensaje.strip(),
        "datos": [],
        "campos": {"pid": m.group("pid") or ""},
    }


def _lineas(ruta):
    abrir = gzip.open if ruta.suffix == ".gz" else open
    with abrir(ruta, "rt", encoding="utf-8", errors="replace") as f:
        yield from f


def leer_eventos(log, maximo=1000, desde=None, servidor=None, raiz="/"):
    """Lee hasta `maximo` eventos de un log ("auth", "syslog" o "kern"), del más reciente al más antiguo.

    Si el sistema no tiene ese archivo regresa una lista vacía.

    Raises:
        LogSinPermiso: si los archivos existen pero ninguno se pudo leer.
    """
    if log not in ARCHIVOS:
        raise ValueError(f"Log desconocido: {log}. Usa: {', '.join(ARCHIVOS)}")

    rutas = [r for base in ARCHIVOS[log] for r in archivos_de(base, raiz)]
    eventos, sin_permiso, leidos = [], 0, 0
    for ruta in rutas:
        try:
            referencia = datetime.fromtimestamp(ruta.stat().st_mtime)
            for linea in _lineas(ruta):
                evento = interpretar_linea(linea, log, referencia)
                if evento and (desde is None or evento["fecha"] >= desde):
                    eventos.append(evento)
            leidos += 1
        except PermissionError:
            sin_permiso += 1
        except (OSError, EOFError):     # .gz dañado o archivo que desapareció al rotar
            continue
    if rutas and sin_permiso and not leidos:
        raise LogSinPermiso(log)

    eventos.sort(key=lambda e: e["fecha"], reverse=True)
    return eventos[:maximo]
