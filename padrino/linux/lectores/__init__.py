"""Lectores de registros de Linux.

Cada lector convierte lo que lee al mismo formato de evento que usa el resto
del programa (motor de reglas, filtros, exportación y reporte):

    {"fecha", "log", "nivel", "fuente", "event_id", "equipo", "mensaje", "datos", "campos"}

- `journald.py`: `journalctl -o json` (fuente principal).
- `archivos.py`: auth.log / secure / syslog / kern.log, incluidos los rotados .gz
  (respaldo para sistemas sin journald, como contenedores o distros antiguas).

Notas del formato en Linux:
- No hay Event IDs: `event_id` siempre es 0 y las reglas identifican los
  eventos por fuente + patrón de texto (fase 2).
- `fuente` es el programa que escribió el mensaje (sshd, sudo, kernel...).
- `campos` guarda datos extra del journal (unidad de systemd, PID, UID,
  arranque) que no se exportan tal cual.
"""

import os

# Niveles en español, del más grave al menos grave
NIVELES = ("critico", "error", "advertencia", "info", "depuracion")

# Grupos que pueden leer todo el journal y los logs de /var/log en las distros comunes
GRUPOS_CON_PERMISO = ("adm", "systemd-journal", "wheel")


class LogSinPermiso(Exception):
    """El registro existe pero el usuario actual no puede leerlo."""


class LectorNoDisponible(Exception):
    """El sistema no tiene esta fuente de registros (p. ej. no hay journalctl)."""


def tiene_permisos():
    """True si el proceso puede leer todos los registros: root o miembro de adm,
    systemd-journal o wheel. En sistemas que no son Linux regresa False."""
    try:
        import grp
    except ImportError:          # Windows / macOS
        return False
    if os.geteuid() == 0:
        return True
    nombres = set()
    for gid in os.getgroups():
        try:
            nombres.add(grp.getgrgid(gid).gr_name)
        except KeyError:
            pass
    return bool(nombres & set(GRUPOS_CON_PERMISO))
