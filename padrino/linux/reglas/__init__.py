"""Reglas de Linux: el motor vive en `padrino.nucleo.reglas`, común a Windows y Linux.

Este módulo lo reexporta para que el código heredado de AWELO siga igual.
Las reglas de Linux se reconocen por fuente + patrón de texto (no hay Event IDs).
Las reglas de `salud.py` y `seguridad.py` se marcan con `de_plataforma("linux", ...)`
para que no se disparen con eventos de la otra plataforma al evaluarlos juntos.
"""

from padrino.nucleo.reglas import (  # noqa: F401
    GRAVEDADES,
    Hallazgo,
    Regla,
    dato,
    de_plataforma,
    evaluar,
    plataforma_del_evento,
    rafagas,
)
