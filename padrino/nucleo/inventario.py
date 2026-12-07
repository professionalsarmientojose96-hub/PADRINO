"""Inventario de software instalado (tarea 2.7): lo común a Windows y Linux.

    padrino inventario                         la lista en pantalla
    padrino inventario --salida programas.csv  completa, en CSV (o .json)
    padrino analizar --inventario              y dentro del análisis del equipo

Cada plataforma lo lee a su manera (padrino.windows.inventario: el registro;
padrino.linux.inventario: dpkg o rpm) y aquí se normaliza: un programa es su nombre,
versión y editor, sin repetidos y en orden alfabético. Nada más: ni rutas de instalación
ni a qué usuario pertenece (las rutas suelen traer el nombre del usuario).

Es el inventario del equipo donde corre `padrino`, no el de un archivo de eventos.
"""

import csv
import json
import re
import socket
from datetime import datetime
from pathlib import Path

FORMATO = "padrino-inventario"
VERSION_FORMATO = 1
FUENTES = ("registro", "dpkg", "rpm")
CAMPOS_PROGRAMA = ("nombre", "version", "editor")
MOSTRAR = 50          # programas que se muestran en pantalla; el resto, con --salida

_ESPACIOS = re.compile(r"\s+")


class InventarioNoDisponible(RuntimeError):
    """No hay de dónde leer el software instalado en este sistema."""


def _limpio(texto):
    if not isinstance(texto, str):
        texto = "" if texto is None else str(texto)
    return _ESPACIOS.sub(" ", texto.replace("\x00", "")).strip()


def programa(nombre, version="", editor=""):
    """Un programa con la forma del protocolo, o None si no tiene nombre."""
    nombre = _limpio(nombre)
    if not nombre:
        return None
    return {"nombre": nombre, "version": _limpio(version), "editor": _limpio(editor)}


def armar(fuente, programas):
    """El inventario: sin repetidos (el mismo programa en dos vistas del registro o dos
    arquitecturas) y ordenado por nombre."""
    if fuente not in FUENTES:
        raise ValueError(f"fuente desconocida: {fuente!r}")
    unicos = {}
    for p in programas:
        if p:
            unicos.setdefault((p["nombre"].casefold(), p["version"], p["editor"].casefold()), p)
    return {"fuente": fuente, "programas": [unicos[k] for k in sorted(unicos)]}


def validar(inventario):
    """Regresa el inventario si tiene la forma de docs/protocolo.md; si no, ValueError."""
    if not isinstance(inventario, dict) or inventario.get("fuente") not in FUENTES:
        raise ValueError(f"inventario: la fuente debe ser una de {', '.join(FUENTES)}")
    programas = inventario.get("programas")
    if not isinstance(programas, list):
        raise ValueError("inventario: programas debe ser una lista")
    for i, p in enumerate(programas):
        if (not isinstance(p, dict) or sorted(p) != sorted(CAMPOS_PROGRAMA)
                or not all(isinstance(p[c], str) for c in CAMPOS_PROGRAMA) or not p["nombre"]):
            raise ValueError(f"inventario: el programa {i} debe tener nombre, version y editor (texto)")
    return inventario


def en_texto(inventario, mostrar=MOSTRAR):
    programas = inventario["programas"]
    n = len(programas)
    lineas = [f"Software instalado: {n} {'programa' if n == 1 else 'programas'} "
              f"(leído de: {inventario['fuente']})"]
    visibles = programas[:mostrar]
    if visibles:
        ancho_n = min(max(len(p["nombre"]) for p in visibles), 50)
        ancho_v = min(max(len(p["version"]) for p in visibles), 24)
        for p in visibles:
            lineas.append(f"  {p['nombre'][:50].ljust(ancho_n)}  {p['version'][:24].ljust(ancho_v)}  "
                          f"{p['editor']}".rstrip())
    if n > len(visibles):
        lineas.append(f"  ... y {n - len(visibles)} más: guarda la lista completa con "
                      "--salida inventario.csv (o .json)")
    return "\n".join(lineas)


def documento(inventario, plataforma, *, equipo=None, generado=None):
    """El inventario solo (sin análisis), como lo guarda `padrino inventario --salida X.json`."""
    from padrino import __version__

    return {"formato": FORMATO, "version_formato": VERSION_FORMATO, "padrino": __version__,
            "generado": (generado or datetime.now()).isoformat(timespec="seconds"),
            "equipo": equipo or socket.gethostname(), "plataforma": plataforma, **inventario}


def guardar(inventario, salida, plataforma):
    """CSV (para abrirlo en Excel) si la ruta termina en .csv; si no, JSON."""
    ruta = Path(salida)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    if ruta.suffix.lower() == ".csv":
        with ruta.open("w", newline="", encoding="utf-8-sig") as f:
            escritor = csv.DictWriter(f, fieldnames=CAMPOS_PROGRAMA)
            escritor.writeheader()
            escritor.writerows(inventario["programas"])
    else:
        ruta.write_text(json.dumps(documento(inventario, plataforma), ensure_ascii=False, indent=1) + "\n",
                        encoding="utf-8")
    return ruta


AVISO_ARCHIVO = ("El inventario es del equipo donde corre padrino, no de un archivo de eventos: "
                 "córrelo en ese equipo, sin --desde-archivo.")


def comando(args, leer, plataforma):
    """`padrino inventario`, igual en las dos plataformas. leer: la función de la plataforma."""
    if getattr(args, "desde_archivo", None):
        print(AVISO_ARCHIVO)
        return 1
    if getattr(args, "servidor", None):
        print("El inventario solo se lee del equipo local: córrelo en ese equipo, sin --servidor.")
        return 1
    try:
        inventario = leer()
    except InventarioNoDisponible as e:
        print(f"PADRINO · {e}")
        return 1
    print(en_texto(inventario))
    if args.salida:
        print(f"\nInventario completo: {guardar(inventario, args.salida, plataforma)}")
    return 0


def para_analisis(args, leer):
    """El inventario para `padrino analizar --inventario`, o None (con el motivo en pantalla)."""
    if not getattr(args, "inventario", False):
        return None
    if getattr(args, "desde_archivo", None) or getattr(args, "servidor", None):
        print("Sin inventario: " + (AVISO_ARCHIVO if args.desde_archivo
                                    else "solo se lee del equipo local."))
        return None
    try:
        return leer()
    except InventarioNoDisponible as e:
        print(f"Sin inventario: {e}")
        return None
