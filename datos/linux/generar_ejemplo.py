"""Genera datos/linux/eventos_ejemplo.json: eventos SINTÉTICOS (inventados) para la demo y los tests.

Ningún dato sale de un equipo real: usuarios, equipo, IPs (rangos de documentación
192.0.2.x, 198.51.100.x y 203.0.113.x) y mensajes están inventados, con el mismo
formato que escriben el kernel, systemd, sshd, sudo y compañía.

Cuenta una historia de 30 días en un servidor:
- Un disco (sdb) que se va dañando: SMART, errores de lectura y del sistema de archivos.
- Un cuelgue del kernel que termina en un apagado de golpe.
- Un ataque de fuerza bruta por SSH que logra entrar como root, crea una cuenta,
  le da sudo, deja una tarea en cron, habilita un servicio, apaga el firewall y
  vacía auth.log.
- Además de todo lo normal: inicios por SSH del equipo, sudo, cron, servicios.

Uso:
    python datos/linux/generar_ejemplo.py

Usa una semilla fija: el archivo sale idéntico cada vez.
"""

import json
import random
from datetime import datetime, timedelta
from pathlib import Path

SEMILLA = 2026
FIN = datetime(2026, 11, 30, 22, 0)   # último instante cubierto
DIAS = 30
EQUIPO = "servidor-demo"
SALIDA = Path(__file__).with_name("eventos_ejemplo.json")

# Arranques: (día de inicio, ¿terminó limpio?). El último es el actual.
ARRANQUES = [(0, True), (9, False), (16, True), (24, None)]

rnd = random.Random(SEMILLA)
eventos = []


def dia_inicio(dia):
    return (FIN - timedelta(days=DIAS - 1 - dia)).replace(hour=0, minute=0, second=0)


def momento(dia=None, hora=None):
    """Fecha al azar dentro del periodo; con más actividad de día que de noche."""
    dia = rnd.randrange(DIAS) if dia is None else dia
    if hora is None:
        hora = rnd.choices(range(24), weights=[1, 1, 1, 1, 1, 1, 2, 4, 7, 9, 9, 8,
                                                6, 8, 9, 9, 8, 7, 6, 6, 5, 4, 3, 2])[0]
    return dia_inicio(dia).replace(hour=hora, minute=rnd.randrange(60), second=rnd.randrange(60))


def arranque_de(fecha):
    """ID del arranque al que pertenece una fecha."""
    actual = None
    for i, (dia, _) in enumerate(ARRANQUES):
        if fecha >= dia_inicio(dia).replace(hour=7):
            actual = f"{i + 1:032x}"
    return actual or f"{1:032x}"


def agregar(fecha, nivel, fuente, mensaje, unidad="", pid=None):
    if fecha > FIN:
        return
    prioridad = {"critico": 2, "error": 3, "advertencia": 4, "info": 6, "depuracion": 7}[nivel]
    eventos.append({
        "fecha": fecha.isoformat(), "plataforma": "linux", "log": "journal", "nivel": nivel,
        "fuente": fuente, "event_id": 0, "equipo": EQUIPO, "mensaje": mensaje,
        "campos": {"arranque": arranque_de(fecha), "unidad": unidad,
                   "pid": str(pid or rnd.randrange(300, 60000)), "prioridad": prioridad},
    })


# ------------------------------------------------------------------ arranques

for i, (dia, limpio) in enumerate(ARRANQUES):
    inicio = dia_inicio(dia).replace(hour=7, minute=2, second=10)
    agregar(inicio, "info", "kernel", "Linux version 6.8.0-49-generic (buildd@ejemplo) #49-Ubuntu SMP")
    agregar(inicio + timedelta(seconds=2), "info", "systemd-journald", "Journal started",
            "systemd-journald.service", 312)
    agregar(inicio + timedelta(seconds=9), "info", "systemd", "Reached target multi-user.target - Multi-User System.")
    if i + 1 < len(ARRANQUES):
        fin = dia_inicio(ARRANQUES[i + 1][0]).replace(hour=6, minute=58, second=40)
        if limpio:
            agregar(fin, "info", "systemd", "Reached target poweroff.target - System Power Off.")
            agregar(fin + timedelta(seconds=1), "info", "systemd", "Shutting down.")
            agregar(fin + timedelta(seconds=2), "info", "systemd-journald", "Journal stopped",
                    "systemd-journald.service", 312)
        else:
            # Cuelgue: errores del kernel y después nada más (apagado de golpe)
            agregar(fin - timedelta(minutes=3), "critico", "kernel",
                    "BUG: kernel NULL pointer dereference, address: 0000000000000008")
            agregar(fin - timedelta(minutes=3) + timedelta(seconds=1), "critico", "kernel",
                    "Oops: 0002 [#1] PREEMPT SMP NOPTI")
            agregar(fin - timedelta(minutes=2), "error", "kernel",
                    "watchdog: BUG: soft lockup - CPU#2 stuck for 22s! [kworker/2:1:4410]")

# ------------------------------------------------------------------ ruido normal

SERVICIOS = [("nginx.service", "A high performance web server and a reverse proxy server"),
             ("postgresql.service", "PostgreSQL RDBMS"),
             ("backup-nocturno.service", "Respaldo nocturno"),
             ("apt-daily.service", "Daily apt download activities"),
             ("logrotate.service", "Rotate log files")]
for _ in range(520):
    unidad, descripcion = rnd.choice(SERVICIOS)
    accion = rnd.choice(["Starting", "Started", "Finished"])
    agregar(momento(), "info", "systemd", f"{accion} {unidad} - {descripcion}.")
for dia in range(DIAS):
    for hora in range(0, 24, 2):
        agregar(dia_inicio(dia).replace(hour=hora, minute=17, second=1), "info", "CRON",
                "pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)")
for _ in range(160):
    agregar(momento(), "info", "kernel", rnd.choice([
        "e1000e: eno1 NIC Link is Up 1000 Mbps Full Duplex, Flow Control: Rx/Tx",
        "audit: type=1400 apparmor=\"STATUS\" operation=\"profile_load\" name=\"nginx\"",
        "EXT4-fs (sda2): mounted filesystem with ordered data mode. Quota mode: none.",
    ]))
for _ in range(90):
    agregar(momento(), "advertencia", "systemd-resolved",
            "Using degraded feature set UDP instead of UDP+EDNS0 for DNS server 192.0.2.53.",
            "systemd-resolved.service")
for _ in range(40):
    agregar(momento(), "error", "postgres", "FATAL:  password authentication failed for user \"app\"",
            "postgresql.service")
for _ in range(25):
    agregar(momento(), "advertencia", "nginx",
            "upstream timed out (110: Connection timed out) while reading response header",
            "nginx.service")

# Inicios normales por SSH del equipo, y su sudo / su
for dia in range(DIAS):
    if dia_inicio(dia).weekday() < 5:
        quien, ip = rnd.choice([("ana", "192.0.2.10"), ("luis", "192.0.2.11")])
        f = momento(dia, rnd.randrange(8, 11))
        agregar(f, "info", "sshd", f"Accepted publickey for {quien} from {ip} port "
                f"{rnd.randrange(40000, 65000)} ssh2: ED25519 SHA256:EjemploSinValor", "ssh.service")
        agregar(f + timedelta(minutes=3), "info", "sudo",
                f"{quien} : TTY=pts/0 ; PWD=/home/{quien} ; USER=root ; COMMAND=/usr/bin/apt update")
for _ in range(4):
    agregar(momento(), "info", "su",
            "pam_unix(su:session): session opened for user root(uid=0) by ana(uid=1000)")
for _ in range(3):
    agregar(momento(), "advertencia", "sudo", "pam_unix(sudo:auth): authentication failure; "
            "logname=luis uid=1001 euid=0 tty=/dev/pts/0 ruser=luis rhost=  user=luis")
agregar(momento(20, 16), "advertencia", "sudo",
        "invitado : user NOT in sudoers ; TTY=pts/2 ; PWD=/home/invitado ; USER=root ; COMMAND=/bin/bash")
agregar(momento(5, 12), "info", "crontab", "(ana) REPLACE (ana)")

# ------------------------------------------------------------------ salud

for _ in range(3):
    agregar(momento(rnd.randrange(3, 12)), "critico", "smartd",
            "Device: /dev/sdb [SAT], 8 Currently unreadable (pending) sectors", "smartd.service")
for _ in range(5):
    agregar(momento(rnd.randrange(6, 14)), "error", "kernel",
            f"blk_update_request: I/O error, dev sdb, sector {rnd.randrange(10**6, 10**7)} op 0x0:(READ)")
for _ in range(2):
    agregar(momento(rnd.randrange(6, 14)), "error", "kernel",
            "ata2.00: exception Emask 0x0 SAct 0x0 SErr 0x0 action 0x6 frozen")
agregar(momento(13), "error", "kernel", "EXT4-fs error (device sdb1): ext4_find_entry:1455: "
        "inode #2: comm rsync: reading directory lblock 0")
for _ in range(2):
    agregar(momento(rnd.randrange(14, 22)), "error", "kernel",
            f"Out of memory: Killed process {rnd.randrange(2000, 30000)} (java) total-vm:8123456kB, "
            "anon-rss:6012345kB")
for _ in range(3):
    agregar(momento(rnd.randrange(12, 15)), "error", "postgres",
            'could not write to file "base/pgsql_tmp/pgsql_tmp1234.0": No space left on device',
            "postgresql.service")
for _ in range(5):
    agregar(momento(rnd.randrange(18, 25), rnd.randrange(13, 17)), "advertencia", "kernel",
            "CPU3: Package temperature above threshold, cpu clock throttled (total events = 41)")
for _ in range(2):
    agregar(momento(rnd.randrange(DIAS), 6), "error", "systemd",
            "apt-daily-upgrade.service: Failed with result 'exit-code'.", "apt-daily-upgrade.service")
agregar(momento(11, 6), "error", "apt-get",
        "E: Failed to fetch http://archive.ejemplo.test/ubuntu/pool/main/o/openssl.deb  404  Not Found")
for _ in range(3):
    f = momento(rnd.randrange(12, 15))
    agregar(f, "error", "systemd", "Failed to start nginx.service - A high performance web server "
            "and a reverse proxy server.", "nginx.service")
    agregar(f + timedelta(seconds=1), "error", "systemd",
            "nginx.service: Failed with result 'exit-code'.", "nginx.service")
for _ in range(4):
    agregar(momento(rnd.randrange(6, 14), 2), "error", "systemd",
            "backup-nocturno.service: Failed with result 'timeout'.", "backup-nocturno.service")
for _ in range(2):
    agregar(momento(), "advertencia", "kernel",
            f"python3[{rnd.randrange(1000, 9000)}]: segfault at 0 ip 00007f3a1b2c sp 00007ffd error 4 "
            "in libc.so.6")
agregar(momento(19), "error", "systemd-coredump", "Process 9911 (node) of user 1001 dumped core.")

# ------------------------------------------------------------------ seguridad

# Intentos sueltos de bots, desde varias IPs
for _ in range(45):
    ip = f"198.51.100.{rnd.randrange(2, 250)}"
    cuenta = rnd.choice(["root", "admin", "test", "oracle", "ubuntu", "git"])
    previo = "invalid user " if cuenta not in ("root",) else ""
    agregar(momento(), "info", "sshd", f"Failed password for {previo}{cuenta} from {ip} port "
            f"{rnd.randrange(30000, 65000)} ssh2", "ssh.service")

# Ráfaga 1: 12 intentos en 6 minutos (día 8)
inicio = momento(8, 3)
for i in range(12):
    agregar(inicio + timedelta(seconds=30 * i), "info", "sshd",
            f"Failed password for invalid user {rnd.choice(['admin', 'test', 'user'])} from "
            f"198.51.100.77 port {rnd.randrange(30000, 65000)} ssh2", "ssh.service")

# Ráfaga 2 (día 26, madrugada): fuerza bruta que logra entrar como root
inicio = dia_inicio(26).replace(hour=3, minute=12, second=5)
for i in range(40):
    cuenta = rnd.choice(["root", "root", "admin", "oracle", "ubuntu"])
    previo = "" if cuenta == "root" else "invalid user "
    agregar(inicio + timedelta(seconds=12 * i), "info", "sshd",
            f"Failed password for {previo}{cuenta} from 203.0.113.45 port "
            f"{rnd.randrange(30000, 65000)} ssh2", "ssh.service")
dentro = inicio + timedelta(minutes=9)
pasos = [
    ("sshd", "info", "Accepted password for root from 203.0.113.45 port 51544 ssh2"),
    ("useradd", "info", "new user: name=soporte, UID=1003, GID=1003, home=/home/soporte, shell=/bin/bash"),
    ("usermod", "info", "add 'soporte' to group 'sudo'"),
    ("usermod", "info", "add 'soporte' to shadow group 'sudo'"),
    ("crontab", "info", "(soporte) REPLACE (soporte)"),
    ("sudo", "info", "soporte : TTY=pts/1 ; PWD=/home/soporte ; USER=root ; "
                     "COMMAND=/usr/bin/systemctl enable --now actualizador.service"),
    ("sudo", "info", "soporte : TTY=pts/1 ; PWD=/home/soporte ; USER=root ; COMMAND=/usr/sbin/ufw disable"),
    ("sudo", "info", "soporte : TTY=pts/1 ; PWD=/home/soporte ; USER=root ; "
                     "COMMAND=/usr/bin/truncate -s 0 /var/log/auth.log"),
    ("sudo", "info", "soporte : TTY=pts/1 ; PWD=/home/soporte ; USER=root ; "
                     "COMMAND=/usr/bin/journalctl --vacuum-time=2d"),
]
for i, (fuente, nivel, mensaje) in enumerate(pasos):
    agregar(dentro + timedelta(minutes=i, seconds=rnd.randrange(50)), nivel, fuente, mensaje,
            "ssh.service" if fuente == "sshd" else "")

# ------------------------------------------------------------------

eventos.sort(key=lambda e: e["fecha"], reverse=True)
SALIDA.write_text(json.dumps(eventos, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
print(f"{len(eventos)} eventos sintéticos → {SALIDA}")
