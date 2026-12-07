"""Filtros sobre eventos ya leídos (diccionarios de lector.a_diccionario).

No dependen de pywin32, así que también sirven para eventos cargados desde
un archivo (fase 4).
"""

from datetime import datetime, timedelta

NIVELES_VALIDOS = ("error", "advertencia", "info", "auditoria_exito", "auditoria_fallo")


def fecha_desde_dias(dias):
    """Fecha de hace `dias` días; None si dias es 0 o None (sin límite)."""
    if not dias:
        return None
    return datetime.now() - timedelta(days=dias)


def filtrar(eventos, niveles=None, ids=None, desde=None):
    """Regresa los eventos que cumplen TODOS los filtros dados.

    Args:
        niveles: lista de niveles ("error", "advertencia", ...); None = todos.
        ids: lista de Event IDs; None = todos.
        desde: datetime; None = sin límite.
    """
    niveles = set(niveles) if niveles else None
    ids = set(ids) if ids else None
    return [
        e for e in eventos
        if (niveles is None or e["nivel"] in niveles)
        and (ids is None or e["event_id"] in ids)
        and (desde is None or e["fecha"] >= desde)
    ]
