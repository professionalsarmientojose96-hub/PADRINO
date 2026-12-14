"""Leer eventos desde un archivo JSON en lugar del Visor de eventos.

Sirve para la demo, los tests y para analizar en cualquier sistema (Linux,
GitHub Actions...) una exportación hecha antes con --exportar json. No usa
pywin32.

`FuenteArchivo` imita la interfaz de `padrino.windows.lector` (leer_eventos,
LogSinPermiso, es_administrador), así cli.py la usa sin distinguir.

Ojo: las exportaciones no incluyen los campos crudos ("datos") por privacidad,
así que al reanalizar una exportación algunas reglas de seguridad (Escritorio
remoto, grupo Administradores) no se pueden evaluar. Los eventos de ejemplo
sí los traen.
"""

import json
from datetime import datetime, timedelta
from pathlib import Path


def cargar_eventos(ruta):
    """Lee un JSON (lista de eventos) y convierte las fechas a datetime."""
    datos = json.loads(Path(ruta).read_text(encoding="utf-8-sig"))
    if not isinstance(datos, list):
        raise ValueError("El archivo debe contener una lista de eventos.")
    eventos = []
    for e in datos:
        eventos.append({
            "fecha": datetime.fromisoformat(e["fecha"]),
            "log": e["log"],
            "nivel": e.get("nivel", "info"),
            "fuente": e.get("fuente", ""),
            "event_id": int(e["event_id"]),
            "equipo": e.get("equipo", ""),
            "mensaje": e.get("mensaje") or "",
            "datos": list(e.get("datos") or []),
            # Los canales modernos (Defender...) traen también los datos por nombre
            **({"campos": dict(e["campos"])} if isinstance(e.get("campos"), dict) else {}),
        })
    eventos.sort(key=lambda e: e["fecha"], reverse=True)
    return eventos


class FuenteArchivo:
    """Fuente de eventos con la misma interfaz que padrino.windows.lector."""

    class LogSinPermiso(Exception):
        pass

    def __init__(self, ruta):
        self.ruta = Path(ruta)
        self.eventos = cargar_eventos(ruta)

    @property
    def ultima_fecha(self):
        return self.eventos[0]["fecha"] if self.eventos else datetime.now()

    def desde_dias(self, dias):
        """Como filtros.fecha_desde_dias, pero contando desde el evento más reciente
        del archivo (si no, unos datos de ejemplo de hace meses no entrarían en "30 días")."""
        return self.ultima_fecha - timedelta(days=dias) if dias else None

    def leer_eventos(self, log, maximo=1000, desde=None, servidor=None):
        resultado = []
        for e in self.eventos:
            if e["log"] != log:
                continue
            if desde is not None and e["fecha"] < desde:
                break
            resultado.append(e)
            if len(resultado) >= maximo:
                break
        return resultado

    @staticmethod
    def es_administrador():
        return True   # un archivo no necesita permisos especiales
