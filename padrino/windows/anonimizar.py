"""Anonimización: vive en `padrino.nucleo.anonimizar`, común a Windows y Linux.

Este módulo la reexporta para que el código heredado de AWELA siga igual.
"""

from padrino.nucleo.anonimizar import Anonimizador, anonimizar_eventos  # noqa: F401
