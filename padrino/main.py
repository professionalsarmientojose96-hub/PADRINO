"""Comando `padrino`: un solo comando para Windows y Linux.

Detecta la plataforma y pasa todo lo demás al CLI que corresponde
(`padrino.windows.cli`, tomado de AWELA, o `padrino.linux.cli`, tomado de AWELO).
Los comandos son los mismos en los dos sistemas; las opciones de lectura son
propias de cada uno porque sus registros son distintos (en Windows `--log System`
o `--id 41`; en Linux `--origen journald` o `--unidad ssh`).

Cómo se decide la plataforma, en este orden:
  1. `--plataforma windows|linux`, si se da.
  2. Con `--desde-archivo`, la de los eventos del archivo (así la demo de Windows
     se puede ver en Linux y al revés).
  3. El sistema en el que corre.

Uso:
    padrino [eventos|salud|seguridad|reporte|analizar|inventario|postura] [opciones de la plataforma]
    python -m padrino ...                     (lo mismo, sin instalar el comando)

Ejemplos:
    padrino salud --dias 90
    padrino reporte --abrir
    padrino analizar                                                      # JSON para la flota
    padrino inventario --salida salidas/inventario.csv                   # software instalado
    padrino postura                                                       # cómo está el equipo hoy
    padrino reporte --desde-archivo datos/linux/eventos_ejemplo.json      # demo en cualquier sistema
    padrino --plataforma linux --help                                     # opciones de Linux
"""

import json
import sys
from collections import Counter
from pathlib import Path

from padrino import __version__
from padrino.nucleo.evento import PLATAFORMAS, plataforma_de_log

AYUDA = f"""\
PADRINO {__version__} — Platform Audit, Detection & Response for Infrastructure, Nodes & Operations
Revisa los registros de Windows y de Linux y explica en español qué encontró.

Uso: padrino [eventos|salud|seguridad|reporte|analizar|inventario|postura] [--plataforma windows|linux] [opciones]

  eventos     lista eventos filtrados (por defecto)
  salud       problemas conocidos del equipo
  seguridad   actividad sospechosa (administrador en Windows; sudo o grupo adm en Linux)
  reporte     reporte HTML con semáforo, gráficas y resumen ejecutivo
  analizar    hallazgos y resumen del equipo en JSON, sin los eventos (para unir varios equipos)
  inventario  software instalado: nombre, versión y editor (--salida a CSV o JSON)
  postura     cómo está el equipo hoy: antivirus, cifrado, firewall, actualizaciones, cuentas

  --plataforma windows|linux   forzar la plataforma (si no, se detecta sola)
  --version                    mostrar la versión
"""


class PlataformaDesconocida(Exception):
    """No se pudo saber si los eventos son de Windows o de Linux."""


def _valor(argv, opcion):
    """Valor de `--opcion VALOR` o `--opcion=VALOR` en argv, o None."""
    for i, arg in enumerate(argv):
        if arg == opcion and i + 1 < len(argv):
            return argv[i + 1]
        if arg.startswith(opcion + "="):
            return arg.split("=", 1)[1]
    return None


def _sin_opcion(argv, opcion):
    """argv sin `--opcion VALOR` ni `--opcion=VALOR`."""
    resultado, saltar = [], False
    for i, arg in enumerate(argv):
        if saltar:
            saltar = False
        elif arg == opcion:
            saltar = i + 1 < len(argv)
        elif not arg.startswith(opcion + "="):
            resultado.append(arg)
    return resultado


def plataforma_de_archivo(ruta):
    """Plataforma de los eventos de un JSON exportado (o de ejemplo).

    Usa la llave "plataforma" o, si no está (exportaciones de AWELA), el nombre
    del log. Si hay eventos de las dos plataformas, no adivina.
    """
    datos = json.loads(Path(ruta).read_text(encoding="utf-8-sig"))
    if not isinstance(datos, list):
        raise PlataformaDesconocida(f"{ruta} no contiene una lista de eventos")
    conteo = Counter(
        (e.get("plataforma") or plataforma_de_log(e.get("log"))) for e in datos if isinstance(e, dict))
    conteo.pop(None, None)
    if len(conteo) != 1:
        detalle = ("trae eventos de Windows y de Linux" if len(conteo) > 1
                   else "no tiene eventos de una plataforma conocida")
        raise PlataformaDesconocida(f"{ruta} {detalle}: indica cuál con --plataforma windows o linux")
    return next(iter(conteo))


def plataforma_del_sistema(sistema=None):
    sistema = sistema or sys.platform
    if sistema == "win32":
        return "windows"
    if sistema.startswith("linux"):
        return "linux"
    return None


def detectar_plataforma(argv, sistema=None):
    """La plataforma para estos argumentos (ver el orden en el docstring del módulo)."""
    elegida = _valor(argv, "--plataforma")
    if elegida is not None:
        if elegida not in PLATAFORMAS:
            raise PlataformaDesconocida(f"plataforma desconocida: {elegida!r} (usa windows o linux)")
        return elegida
    archivo = _valor(argv, "--desde-archivo")
    if archivo:
        return plataforma_de_archivo(archivo)
    plataforma = plataforma_del_sistema(sistema)
    if plataforma is None:
        raise PlataformaDesconocida(
            f"este sistema ({sistema or sys.platform}) no es Windows ni Linux: analiza una "
            "exportación con --desde-archivo ARCHIVO.json")
    return plataforma


def main(argv=None, sistema=None):
    argv = list(sys.argv[1:] if argv is None else argv)

    if "--version" in argv:
        print(f"padrino {__version__}")
        return 0
    if "-h" in argv or "--help" in argv:
        print(AYUDA)
        if _valor(argv, "--plataforma") is None and _valor(argv, "--desde-archivo") is None:
            print("Opciones de este sistema (para las del otro: padrino --plataforma windows|linux --help):\n")

    try:
        plataforma = detectar_plataforma(argv, sistema)
    except PlataformaDesconocida as e:
        print(f"PADRINO: {e}")
        return 1
    except (OSError, ValueError) as e:
        print(f"PADRINO: no se pudo leer {_valor(argv, '--desde-archivo')}: {e}")
        return 1

    if plataforma == "windows":
        from padrino.windows import cli
    else:
        from padrino.linux import cli
    try:
        return cli.main(_sin_opcion(argv, "--plataforma"))
    except SystemExit as e:          # argparse sale así con --help o con opciones inválidas
        return e.code if isinstance(e.code, int) else 1


if __name__ == "__main__":
    sys.exit(main())
