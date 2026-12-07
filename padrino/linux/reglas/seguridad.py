"""Reglas de seguridad para Linux: SSH, sudo, su, cuentas, grupos, cron,
firewall, servicios y registros borrados.

Casi todo sale de la autenticación (sshd, sudo, su, PAM), que solo se puede
leer completa con sudo o desde el grupo adm / systemd-journal.

Varias acciones (borrar logs, habilitar un servicio, tocar el firewall) no
dejan un mensaje propio en el journal. Lo que sí queda es el comando que se
corrió con sudo ("COMMAND=..."), y de ahí se reconocen. Lo que se haga como
root sin sudo no aparece; para eso está la revisión de huecos en
padrino.linux.registros.

Claves compartidas con AWELA: inicio_fallido, inicio_remoto, admin_agregado,
usuario_creado, log_borrado, servicio_instalado.

Uso responsable: revisa solo equipos propios o que administres con permiso.
"""

import re

from padrino.nucleo.catalogo import reglas_de

from . import Regla

FUENTE_REGISTROS = "awelo"   # fuente de los eventos que genera padrino.linux.registros

_SSH = frozenset({"sshd", "sshd-session"})   # OpenSSH 9.8+ usa sshd-session
_GRUPOS_ADMIN = r"(?:sudo|wheel|admin)"
# Comando corrido con sudo con éxito (no "incorrect password" ni "NOT in sudoers")
_SUDO_OK = r"^\s*(?P<quien>\S+) : (?:TTY|PWD)=(?:(?!incorrect password|NOT in sudoers).)*COMMAND="

_RE_INTENTO_SSH = re.compile(r"for (?:invalid user )?(?P<cuenta>\S+) from (?P<ip>[0-9a-fA-F.:]+)")


def _cuenta_desde_ip(evento):
    """'pepe desde 203.0.113.7' a partir de un mensaje de sshd."""
    m = _RE_INTENTO_SSH.search(evento["mensaje"])
    if not m:
        return ""
    ip = m.group("ip")
    if ip in ("127.0.0.1", "::1"):
        return f"{m.group('cuenta')} (local)"
    return f"{m.group('cuenta')} desde {ip}"


def _ip_origen(evento):
    m = _RE_INTENTO_SSH.search(evento["mensaje"])
    return m.group("ip") if m else ""


REGLAS_SEGURIDAD = (
    Regla(
        clave="log_borrado",
        titulo="Registros borrados o vaciados",
        fuentes=frozenset({"sudo", FUENTE_REGISTROS}),
        patrones=(_SUDO_OK + r".*journalctl\b.*--(?:vacuum-\w+|rotate)",
                  _SUDO_OK + r".*\b(?:rm|truncate|shred|unlink)\b.*(?P<objeto>/var/log/\S+)",
                  _SUDO_OK + r".*\bhistory -c\b",
                  r"^El registro (?P<objeto>/var/log/\S+) (?:está vacío|no existe)"),
        gravedad="alta",
        explicacion="Alguien borró, vació o rotó a la fuerza los registros del sistema. Es lo que "
                    "hace un intruso para borrar sus huellas, aunque también puede ser limpieza.",
        recomendacion="Confirma quién lo hizo y por qué. Si no fue a propósito, revisa los demás "
                      "hallazgos de seguridad y considera enviar los logs a otro equipo.",
    ),
    Regla(
        clave="inicio_root_remoto",
        titulo="Inicio de sesión como root por SSH",
        fuentes=_SSH,
        patrones=(r"Accepted \S+ for root from",),
        gravedad="alta",
        explicacion="Alguien entró por SSH directamente con la cuenta root, que tiene control total.",
        recomendacion="Si no fuiste tú, cambia las credenciales de root ya. Desactiva el acceso "
                      "directo: PermitRootLogin no en /etc/ssh/sshd_config y usa sudo.",
        obtener_objeto=_cuenta_desde_ip,
    ),
    Regla(
        clave="admin_agregado",
        titulo="Usuario agregado a un grupo de administradores",
        fuentes=frozenset({"usermod", "gpasswd", "useradd"}),
        patrones=(rf"add '(?P<objeto>[^']+)' to group '{_GRUPOS_ADMIN}'",
                  rf"user (?P<objeto>\S+) added by \S+ to group {_GRUPOS_ADMIN}\b"),
        gravedad="alta",
        explicacion="Una cuenta obtuvo permisos de administrador (grupo sudo, wheel o admin).",
        recomendacion="Verifica que el cambio esté autorizado; si no, quítala con: "
                      "sudo gpasswd -d USUARIO sudo",
    ),
    Regla(
        clave="usuario_creado",
        titulo="Usuario creado",
        fuentes=frozenset({"useradd"}),
        patrones=(r"new user: name=(?P<objeto>[^,\s]+)",),
        gravedad="alta",
        explicacion="Se creó una cuenta de usuario nueva.",
        recomendacion="Confirma que la cuenta sea legítima; los intrusos crean cuentas para "
                      "volver a entrar. Si no la reconoces, bloquéala: sudo usermod -L USUARIO",
    ),
    Regla(
        clave="servicio_instalado",
        titulo="Servicio habilitado",
        fuentes=frozenset({"sudo", "systemd"}),
        patrones=(_SUDO_OK + r".*systemctl\b(?:\s+--\S+)*\s+enable\s+(?:--now\s+)?(?P<objeto>[\w@.-]+)",
                  r"Created symlink .*\.target\.wants/(?P<objeto>[\w@.-]+)"),
        gravedad="media",
        explicacion="Se habilitó un servicio para que arranque solo con el sistema. Es una forma "
                    "común de que un programa malicioso sobreviva a los reinicios.",
        recomendacion="Revisa qué hace: systemctl cat SERVICIO. Si no lo reconoces, "
                      "deshabilítalo: sudo systemctl disable --now SERVICIO",
    ),
    Regla(
        clave="firewall_modificado",
        titulo="Firewall modificado o apagado",
        fuentes=frozenset({"sudo"}),
        patrones=(_SUDO_OK + r".*\b(?P<objeto>ufw (?:disable|reset|allow|delete|default)\b[^;]*)",
                  _SUDO_OK + r".*\b(?P<objeto>(?:ip6?tables|nft)\s+(?:-F|--flush|-X|-P|flush|delete)\b[^;]*)",
                  _SUDO_OK + r".*\b(?P<objeto>firewall-cmd\s+.*--(?:add|remove)-\S+[^;]*)",
                  _SUDO_OK + r".*systemctl\b.*\b(?:stop|disable|mask)\s+(?P<objeto>ufw|firewalld|nftables)\b"),
        gravedad="media",
        explicacion="Se cambiaron las reglas del firewall o se apagó. Un puerto abierto de más "
                    "deja entrar conexiones que antes se bloqueaban.",
        recomendacion="Revisa el estado actual (sudo ufw status verbose o sudo nft list ruleset) y "
                      "deshaz lo que no reconozcas.",
    ),
    Regla(
        clave="inicio_fallido",
        titulo="Intentos fallidos de inicio de sesión por SSH",
        fuentes=_SSH,
        patrones=(r"Failed (?:password|keyboard-interactive/pam) for ",),
        gravedad="media",
        explicacion="Alguien intentó entrar por SSH con una contraseña incorrecta o un usuario que "
                    "no existe. Muchos intentos seguidos desde la misma IP son un ataque de "
                    "fuerza bruta.",
        recomendacion="Usa llaves en lugar de contraseñas (PasswordAuthentication no), no expongas "
                      "SSH a internet si no hace falta e instala fail2ban para bloquear IPs.",
        obtener_objeto=_cuenta_desde_ip,
        umbral=(5, 10),
        gravedad_umbral="alta",
        rafagas_por=_ip_origen,
    ),
    Regla(
        clave="inicio_remoto",
        titulo="Inicio de sesión remoto por SSH",
        fuentes=_SSH,
        patrones=(r"Accepted \S+ for ",),
        gravedad="media",
        explicacion="Alguien entró al equipo por SSH. Es normal si tú o tu equipo lo usan; revisa "
                    "que las cuentas y las IPs sean conocidas.",
        recomendacion="Si ves una IP o cuenta que no reconoces, cambia la contraseña de esa "
                      "cuenta y revisa ~/.ssh/authorized_keys.",
        obtener_objeto=_cuenta_desde_ip,
    ),
    Regla(
        clave="sudo_fallido",
        titulo="Intentos fallidos de sudo",
        fuentes=frozenset({"sudo"}),
        patrones=(r"pam_unix\(sudo(?:-i)?:auth\): authentication failure;.*\buser=(?P<objeto>\S+)",
                  r"^\s*(?P<objeto>\S+) : (?:\d+ incorrect password attempts? ; )?user NOT in sudoers"),
        gravedad="media",
        explicacion="Alguien intentó usar sudo con la contraseña incorrecta o desde una cuenta "
                    "sin permiso de administrador.",
        recomendacion="Si no fuiste tú, alguien está usando esa cuenta: cambia su contraseña y "
                      "revisa quién tiene acceso al equipo.",
    ),
    Regla(
        clave="cron_modificado",
        titulo="Tareas programadas (cron) modificadas",
        fuentes=frozenset({"crontab", "cron"}),
        patrones=(r"\((?P<objeto>[^)\s]+)\) (?:REPLACE|DELETE) \(",),
        gravedad="media",
        explicacion="Se cambiaron las tareas programadas de una cuenta. Cron es otra forma común "
                    "de que un intruso ejecute algo cada cierto tiempo.",
        recomendacion="Revisa las tareas con: sudo crontab -l -u USUARIO",
    ),
    Regla(
        clave="su_root",
        titulo="Cambio a root con su",
        fuentes=frozenset({"su"}),
        patrones=(r"pam_unix\(su(?:-l)?:session\): session opened for user root\S* by (?P<objeto>[^\s(]+)",),
        gravedad="baja",
        explicacion="Una cuenta se cambió a root con su. Es normal si administras el equipo.",
        recomendacion="Prefiere sudo, que registra cada comando. Si no reconoces la cuenta, revísala.",
    ),
)

# Solo para eventos de linux; comprueba claves y gravedades contra padrino.nucleo.catalogo
REGLAS_SEGURIDAD = reglas_de("linux", "seguridad", REGLAS_SEGURIDAD)
