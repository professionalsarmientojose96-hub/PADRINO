"""Filtros sobre eventos ya normalizados (el mismo formato en todos los lectores).

Basado en AWELA 4.0.0, con los niveles de Linux (prioridades de syslog) y
filtros por programa, unidad de systemd y texto.
"""

from datetime import datetime, timedelta

from .lectores import NIVELES

NIVELES_VALIDOS = NIVELES   # critico, error, advertencia, info, depuracion


def fecha_desde_dias(dias):
    """Fecha de hace `dias` días; None si dias es 0 o None (sin límite)."""
    if not dias:
        return None
    return datetime.now() - timedelta(days=dias)


def niveles_hasta(nivel):
    """El nivel dado y todos los más graves: "advertencia" → critico, error, advertencia."""
    if not nivel:
        return None
    return NIVELES[:NIVELES.index(nivel) + 1]


def filtrar(eventos, niveles=None, ids=None, desde=None, fuentes=None, unidades=None, texto=None):
    """Regresa los eventos que cumplen TODOS los filtros dados.

    Args:
        niveles: lista de niveles ("error", "advertencia", ...); None = todos.
        ids: lista de Event IDs (solo eventos de Windows); None = todos.
        desde: datetime; None = sin límite.
        fuentes: programas que escribieron el mensaje (sshd, sudo...), sin
            distinguir mayúsculas; None = todos.
        unidades: unidades de systemd (ssh.service; se puede omitir ".service").
        texto: solo los mensajes que contengan este texto (sin distinguir mayúsculas).
    """
    niveles = set(niveles) if niveles else None
    ids = set(ids) if ids else None
    fuentes = {f.lower() for f in fuentes} if fuentes else None
    unidades = {u if "." in u else u + ".service" for u in unidades} if unidades else None
    texto = texto.lower() if texto else None
    return [
        e for e in eventos
        if (niveles is None or e["nivel"] in niveles)
        and (ids is None or e["event_id"] in ids)
        and (desde is None or e["fecha"] >= desde)
        and (fuentes is None or e["fuente"].lower() in fuentes)
        and (unidades is None or (e.get("campos") or {}).get("unidad") in unidades)
        and (texto is None or texto in e["mensaje"].lower())
    ]
