"""Detección de apagados inesperados comparando arranques.

journald marca cada mensaje con el ID del arranque en que se escribió
(_BOOT_ID, que el lector guarda en campos["arranque"]), y cada vez que inicia
escribe "Journal started". Cuando Linux se apaga bien, los últimos mensajes de
esa sesión lo dicen ("Journal stopped", "Reached target poweroff.target",
"System is rebooting"...). Si una sesión anterior termina sin ninguno de esos
mensajes, el equipo se apagó de golpe.

Por qué sesiones y no solo arranques: en WSL el ID de arranque es del kernel
de la máquina virtual, que sigue vivo aunque se cierre la distro. Un mismo ID
puede juntar varias sesiones de Ubuntu, cada una empezando con
"Journal started". En un equipo físico hay una sesión por arranque.

`apagados_inesperados()` genera un evento sintético por cada sesión así, con
fuente "awelo", para que la regla `apagado_inesperado` lo cuente como
cualquier otro evento.

Limitaciones:
- Requiere journal persistente (/var/log/journal) para tener sesiones
  anteriores, y no funciona con archivos de log ni exportaciones (no traen
  el ID de arranque).
- La sesión actual nunca se evalúa: todavía no termina.
- Si journald se cae y systemd lo reinicia, se ve como un apagado inesperado
  (pasa muy rara vez y también vale la pena revisarlo).
"""

import re

from .reglas.salud import FUENTE_ARRANQUES

_CIERRE_LIMPIO = re.compile(
    r"Journal stopped"
    r"|Reached target (?:System )?(?:Power-Off|Reboot|Shutdown|Halt|Kexec)"
    r"|Reached target (?:shutdown|poweroff|reboot|halt|kexec|final)\.target"
    r"|System is (?:powering down|rebooting|halting)|Shutting down\.?$",
    re.IGNORECASE,
)
_INICIO_JOURNAL = re.compile(r"^Journal started$", re.IGNORECASE)


def _sesiones(eventos):
    """Listas de eventos, una por sesión, de la más vieja a la más reciente.

    Una sesión es un tramo de un mismo arranque que empieza en "Journal started".
    Solo cuentan los eventos que traen ID de arranque.

    Se respeta el orden en que journalctl entrega los eventos (del más reciente
    al más antiguo) en lugar de ordenar por fecha: varios mensajes comparten el
    mismo segundo, y los primeros mensajes del kernel llevan la hora del
    arranque aunque journald los guarda después de "Journal started".
    """
    por_arranque = {}
    for e in reversed(eventos):
        arranque = (e.get("campos") or {}).get("arranque")
        if arranque:
            por_arranque.setdefault(arranque, []).append(e)

    sesiones = []
    for lista in por_arranque.values():
        actual, visto_inicio = [], False
        for e in lista:
            if e["fuente"] == "systemd-journald" and _INICIO_JOURNAL.match(e["mensaje"]):
                # Lo anterior al primer "Journal started" del arranque es el preámbulo
                # (mensajes del kernel guardados al iniciar), no una sesión aparte
                if visto_inicio:
                    sesiones.append(actual)
                    actual = []
                visto_inicio = True
            actual.append(e)
        sesiones.append(actual)
    sesiones.sort(key=lambda s: max(e["fecha"] for e in s))
    return sesiones


def apagados_inesperados(eventos):
    """Eventos sintéticos, uno por cada sesión anterior que terminó sin apagado limpio.

    `eventos` debe venir en el orden de journalctl --reverse (como los entrega el lector).
    """
    resultado = []
    for sesion in _sesiones(eventos)[:-1]:      # la última es la sesión actual
        if any(_CIERRE_LIMPIO.search(e["mensaje"]) for e in sesion):
            continue
        inicio, ultimo = sesion[0], sesion[-1]
        resultado.append({
            "fecha": ultimo["fecha"],
            "plataforma": "linux",
            "log": "journal",
            "nivel": "critico",
            "fuente": FUENTE_ARRANQUES,
            "event_id": 0,
            "equipo": ultimo.get("equipo", ""),
            "mensaje": (f"La sesión iniciada el {inicio['fecha']:%Y-%m-%d %H:%M} terminó el "
                        f"{ultimo['fecha']:%Y-%m-%d %H:%M} sin un apagado limpio. Último mensaje: "
                        f"{ultimo['fuente']}: {ultimo['mensaje'][:200]}"),
            "datos": [],
            "campos": {"arranque": (ultimo.get("campos") or {}).get("arranque", "")},
        })
    return resultado
