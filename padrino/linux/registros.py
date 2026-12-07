"""Detección de registros borrados o vaciados en /var/log.

Quien borra sus huellas como root, sin sudo, no deja el comando en el journal.
Pero el journal y los archivos de rsyslog guardan lo mismo, así que se pueden
comparar:

- `auth.log` / `secure` / `syslog` no existe pero sí quedan sus copias
  rotadas (auth.log.1...): el archivo actual fue borrado.
- El archivo existe pero está vacío y el journal tiene mensajes que debieron
  escribirse ahí después de su última modificación: alguien lo vació.
- `wtmp` (historial de inicios de sesión, lo que muestra `last`) está vacío
  aunque el journal registra sesiones nuevas después.

Cada caso genera un evento sintético con fuente "awelo" para la regla
`log_borrado`. Solo tiene sentido al leer el propio sistema (no con
--desde-archivo).
"""

from datetime import datetime, timedelta
from pathlib import Path

from .lectores.archivos import archivos_de
from .reglas.seguridad import FUENTE_REGISTROS

# Archivo → programas cuyos mensajes rsyslog escribe ahí (Debian/Ubuntu y RHEL/Fedora)
_DE_AUTENTICACION = {"sshd", "sshd-session", "sudo", "su", "login", "useradd", "usermod",
                     "passwd", "gpasswd", "groupadd", "cron", "systemd-logind"}
_REVISAR = {
    "/var/log/auth.log": _DE_AUTENTICACION,
    "/var/log/secure": _DE_AUTENTICACION,
    "/var/log/syslog": None,       # None = cualquier programa
    "/var/log/messages": None,
}
_MARGEN = timedelta(minutes=5)     # rsyslog escribe casi al instante; se da un margen


def _evento(ruta, problema, fecha):
    return {
        "fecha": fecha, "plataforma": "linux", "log": "journal", "nivel": "critico",
        "fuente": FUENTE_REGISTROS, "event_id": 0, "equipo": "",
        "mensaje": f"El registro {ruta} {problema}", "datos": [], "campos": {},
    }


def _ultimo_de(eventos, fuentes):
    fechas = [e["fecha"] for e in eventos
              if e["log"] == "journal" and (fuentes is None or e["fuente"] in fuentes)]
    return max(fechas) if fechas else None


def revisar_registros(eventos, raiz="/"):
    """Eventos sintéticos por cada registro de /var/log borrado o vaciado.

    Args:
        eventos: los eventos del journal ya leídos (para comparar fechas).
        raiz: carpeta raíz; los tests usan una carpeta temporal.
    """
    raiz = Path(raiz)
    resultado = []
    for ruta, fuentes in _REVISAR.items():
        archivo = raiz / ruta.lstrip("/")
        rotados = [r for r in archivos_de(ruta, raiz) if r != archivo]
        try:
            info = archivo.stat()
        except FileNotFoundError:
            if rotados:
                fecha = datetime.fromtimestamp(max(r.stat().st_mtime for r in rotados))
                resultado.append(_evento(ruta, "no existe pero quedan sus copias rotadas: "
                                               "fue borrado.", fecha))
            continue
        except OSError:
            continue
        if info.st_size == 0:
            modificado = datetime.fromtimestamp(info.st_mtime)
            ultimo = _ultimo_de(eventos, fuentes)
            if ultimo and ultimo > modificado + _MARGEN:
                resultado.append(_evento(ruta, f"está vacío desde el {modificado:%Y-%m-%d %H:%M} "
                                               "aunque el journal tiene mensajes posteriores "
                                               "que debieron guardarse ahí.", modificado))

    wtmp = raiz / "var/log/wtmp"
    try:
        info = wtmp.stat()
    except OSError:
        info = None
    if info is not None and info.st_size == 0:
        modificado = datetime.fromtimestamp(info.st_mtime)
        sesiones = [e["fecha"] for e in eventos if e["fuente"] == "systemd-logind"
                    and e["mensaje"].startswith("New session")]
        if sesiones and max(sesiones) > modificado + _MARGEN:
            resultado.append(_evento("/var/log/wtmp", "está vacío aunque hubo inicios de sesión "
                                                      "después: se borró el historial de 'last'.",
                                     modificado))
    return resultado
