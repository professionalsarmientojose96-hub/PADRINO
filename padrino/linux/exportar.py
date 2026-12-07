"""Exportación de eventos a CSV o JSON.

Solo se exportan las columnas públicas: "datos" y "campos" (UID, PID,
arranque...) se quedan fuera por privacidad.

Tomado de AWELA 4.0.0 (se agregó la columna "plataforma" para unir
exportaciones de Windows y Linux en PADRINO).
"""

import csv
import json
from datetime import datetime
from pathlib import Path

COLUMNAS = ["fecha", "plataforma", "log", "nivel", "fuente", "event_id", "equipo", "mensaje"]
FORMATOS = ("csv", "json")


def exportar(eventos, formato, carpeta="salidas"):
    """Guarda los eventos en `carpeta` y regresa la ruta del archivo creado.

    - CSV en UTF-8 con BOM, para que Excel muestre bien los acentos.
    - JSON con las fechas en formato ISO (2026-12-03T19:00:48).
    """
    if formato not in FORMATOS:
        raise ValueError(f"Formato no soportado: {formato}. Usa: {', '.join(FORMATOS)}")

    carpeta = Path(carpeta)
    carpeta.mkdir(parents=True, exist_ok=True)
    ruta = carpeta / f"eventos_{datetime.now():%Y%m%d_%H%M%S}.{formato}"

    if formato == "csv":
        with ruta.open("w", newline="", encoding="utf-8-sig") as f:
            escritor = csv.DictWriter(f, fieldnames=COLUMNAS, extrasaction="ignore")
            escritor.writeheader()
            for e in eventos:
                escritor.writerow({**e, "fecha": e["fecha"].isoformat(sep=" ")})
    else:
        # Solo las columnas públicas: "datos" trae campos crudos sin anonimizar
        datos = [{**{c: e.get(c) for c in COLUMNAS}, "fecha": e["fecha"].isoformat()}
                 for e in eventos]
        ruta.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")

    return ruta
