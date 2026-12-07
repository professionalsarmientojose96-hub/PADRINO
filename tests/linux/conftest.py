"""Configuración común de los tests."""

import sys
from datetime import datetime
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent.parent   # tests/<plataforma>/ → raíz de PADRINO
sys.path.insert(0, str(RAIZ))


def evento(fuente, mensaje="", log="journal", nivel="info", event_id=0, datos=(),
           fecha=datetime(2026, 12, 1, 12, 0), equipo="servidor-prueba"):
    """Arma un evento con el formato normalizado que producen los lectores."""
    return {"fecha": fecha, "log": log, "nivel": nivel, "fuente": fuente, "event_id": event_id,
            "equipo": equipo, "mensaje": mensaje, "datos": list(datos)}
