"""Software instalado en Linux (tarea 2.7): los paquetes de dpkg (Debian, Ubuntu) o rpm
(Fedora, RHEL, openSUSE).

No pide permisos especiales: la base de paquetes la puede leer cualquier usuario. No
cubre snap, flatpak ni lo compilado a mano. Del mantenedor (editor) se queda el nombre,
sin el correo.
"""

import re
import shutil
import subprocess

from padrino.nucleo.inventario import InventarioNoDisponible, armar, programa

DPKG = ["dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Package}\t${Version}\t${Maintainer}\n"]
RPM = ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n"]

_CORREO = re.compile(r"\s*<[^>]*>")


def de_dpkg(texto):
    """Paquetes instalados de la salida de DPKG (el estado 'ii', 'hi'...: la segunda letra es i)."""
    for linea in texto.splitlines():
        partes = linea.split("\t")
        if len(partes) == 4 and len(partes[0]) >= 2 and partes[0][1] == "i":
            yield programa(partes[1], partes[2], _CORREO.sub("", partes[3]))


def de_rpm(texto):
    for linea in texto.splitlines():
        partes = linea.split("\t")
        if len(partes) == 3 and partes[0] != "gpg-pubkey":    # llaves importadas, no programas
            yield programa(partes[0], partes[1], "" if partes[2] == "(none)" else partes[2])


GESTORES = (("dpkg", DPKG, de_dpkg), ("rpm", RPM, de_rpm))


def leer(ejecutar=subprocess.run, buscar=shutil.which):
    for fuente, comando, interpretar in GESTORES:
        if buscar(comando[0]) is None:
            continue
        try:
            r = ejecutar(comando, capture_output=True, text=True, encoding="utf-8", errors="replace",
                         timeout=120, check=False)
        except (OSError, subprocess.TimeoutExpired):
            continue
        programas = [p for p in interpretar(r.stdout) if p] if r.returncode == 0 else []
        if programas:            # un rpm instalado en Debian no tiene paquetes: se sigue buscando
            return armar(fuente, programas)
    raise InventarioNoDisponible("no se encontraron paquetes de dpkg ni de rpm en este sistema")
