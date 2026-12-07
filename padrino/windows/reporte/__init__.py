"""Reporte HTML: vive en `padrino.nucleo.reporte`, común a Windows y Linux.

Este módulo lo reexporta para que el código heredado de AWELA siga igual, y fija
la plataforma: así los niveles y el aviso de permisos son los de Windows aunque
no haya eventos.
"""

from padrino.nucleo.reporte import generar_html as _generar_html
from padrino.nucleo.reporte import guardar  # noqa: F401


def generar_html(eventos, salud, seguridad, **opciones):
    """Como `padrino.nucleo.reporte.generar_html`, con plataforma windows."""
    opciones.setdefault("plataformas", ("windows",))
    return _generar_html(eventos, salud, seguridad, **opciones)
