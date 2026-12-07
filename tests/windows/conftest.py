"""Configuración común de los tests. Corren en cualquier sistema: no usan pywin32."""

import sys
from datetime import datetime
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent.parent   # tests/<plataforma>/ → raíz de PADRINO
sys.path.insert(0, str(RAIZ))

EJEMPLO = RAIZ / "datos" / "windows" / "eventos_ejemplo.json"


@pytest.fixture(scope="session")
def eventos_ejemplo():
    from padrino.windows.archivo import cargar_eventos

    return cargar_eventos(EJEMPLO)


def evento(event_id, fuente, log="System", mensaje="", datos=(), nivel="info",
           fecha=datetime(2026, 12, 1, 12, 0), equipo="PC-PRUEBA"):
    """Arma un evento con el mismo formato que lector.a_diccionario."""
    return {"fecha": fecha, "log": log, "nivel": nivel, "fuente": fuente, "event_id": event_id,
            "equipo": equipo, "mensaje": mensaje, "datos": list(datos)}
