"""Tests de las reglas de seguridad, la revisión de registros borrados y el
comando seguridad. Mensajes con el formato real de sshd, sudo, su, PAM,
useradd, usermod, gpasswd y crontab; datos sintéticos con IPs de documentación.
"""

import json
import os
from datetime import datetime, timedelta

import pytest

from tests.linux.conftest import evento
from padrino.linux import cli as main
from padrino.linux.anonimizar import Anonimizador
from padrino.linux.reglas import evaluar
from padrino.linux.reglas.seguridad import REGLAS_SEGURIDAD
from padrino.linux.registros import revisar_registros

T0 = datetime(2026, 12, 1, 3, 0)


def clave_y_objeto(fuente, mensaje):
    hallazgos = evaluar([evento(fuente, mensaje)], REGLAS_SEGURIDAD)
    if not hallazgos:
        return None, None
    [h] = hallazgos
    objetos = list(h.por_objeto)
    return h.regla.clave, (objetos[0] if objetos else None)


@pytest.mark.parametrize("fuente, mensaje, clave, objeto", [
    ("sshd", "Failed password for invalid user oracle from 203.0.113.7 port 4242 ssh2",
     "inicio_fallido", "oracle desde 203.0.113.7"),
    ("sshd-session", "Failed password for root from 198.51.100.4 port 22 ssh2",
     "inicio_fallido", "root desde 198.51.100.4"),
    ("sshd", "Failed password for pepe from ::1 port 50000 ssh2", "inicio_fallido", "pepe (local)"),
    ("sshd", "Accepted publickey for root from 203.0.113.9 port 5000 ssh2: ED25519 SHA256:x",
     "inicio_root_remoto", "root desde 203.0.113.9"),
    ("sshd", "Accepted password for pepe from 192.0.2.10 port 5000 ssh2",
     "inicio_remoto", "pepe desde 192.0.2.10"),
    ("usermod", "add 'pepe' to group 'sudo'", "admin_agregado", "pepe"),
    ("gpasswd", "user pepe added by root to group wheel", "admin_agregado", "pepe"),
    ("useradd", "new user: name=intruso, UID=1001, GID=1001, home=/home/intruso, shell=/bin/bash",
     "usuario_creado", "intruso"),
    ("sudo", "pepe : TTY=pts/0 ; PWD=/home/pepe ; USER=root ; COMMAND=/usr/bin/journalctl "
             "--vacuum-time=1s", "log_borrado", None),
    ("sudo", "pepe : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/truncate -s 0 "
             "/var/log/auth.log", "log_borrado", "/var/log/auth.log"),
    ("awelo", "El registro /var/log/wtmp está vacío aunque hubo inicios de sesión después",
     "log_borrado", "/var/log/wtmp"),
    ("sudo", "pepe : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/systemctl enable --now "
             "puerta.service", "servicio_instalado", "puerta.service"),
    ("sudo", "pepe : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/sbin/ufw disable",
     "firewall_modificado", "ufw disable"),
    ("sudo", "pepe : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/sbin/iptables -F",
     "firewall_modificado", "iptables -F"),
    ("sudo", "pam_unix(sudo:auth): authentication failure; logname=pepe uid=1000 euid=0 "
             "tty=/dev/pts/0 ruser=pepe rhost=  user=pepe", "sudo_fallido", "pepe"),
    ("sudo", "maria : user NOT in sudoers ; TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls",
     "sudo_fallido", "maria"),
    ("crontab", "(pepe) REPLACE (pepe)", "cron_modificado", "pepe"),
    ("su", "pam_unix(su:session): session opened for user root(uid=0) by pepe(uid=1000)",
     "su_root", "pepe"),
])
def test_reglas_reconocen_mensajes(fuente, mensaje, clave, objeto):
    assert clave_y_objeto(fuente, mensaje) == (clave, objeto)


@pytest.mark.parametrize("fuente, mensaje", [
    # sudo con éxito de un comando normal
    ("sudo", "pepe : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/apt update"),
    # sudo fallido de un comando "peligroso": no se ejecutó, cuenta como sudo fallido aparte
    ("sudo", "pepe : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/tmp ; USER=root ; "
             "COMMAND=/usr/bin/journalctl --vacuum-time=1s"),
    ("sshd", "Invalid user oracle from 203.0.113.7 port 4242"),     # el Failed password ya cuenta
    ("crontab", "(pepe) LIST (pepe)"),
    ("usermod", "add 'pepe' to shadow group 'sudo'"),                # duplicado del anterior
    ("su", "pam_unix(su:session): session opened for user pepe(uid=1000) by root(uid=0)"),
    ("kernel", "[UFW BLOCK] IN=eth0 SRC=203.0.113.7"),
])
def test_mensajes_normales_no_son_hallazgos(fuente, mensaje):
    assert clave_y_objeto(fuente, mensaje) == (None, None)


def fallo_ssh(minuto, ip="203.0.113.7", cuenta="admin"):
    return evento("sshd", f"Failed password for invalid user {cuenta} from {ip} port 4242 ssh2",
                  fecha=T0 + timedelta(minutes=minuto))


def test_fuerza_bruta_por_ip_sube_a_alta():
    # 5 intentos en 4 minutos desde la misma IP, probando cuentas distintas
    eventos = [fallo_ssh(m, cuenta=f"u{m}") for m in range(5)]
    [h] = evaluar(eventos, REGLAS_SEGURIDAD)
    assert h.gravedad == "alta"
    assert h.rafagas_por_grupo == [("203.0.113.7", T0, T0 + timedelta(minutes=4), 5)]


def test_intentos_desde_ips_distintas_no_son_rafaga():
    eventos = [fallo_ssh(m, ip=f"198.51.100.{m}") for m in range(5)]
    [h] = evaluar(eventos, REGLAS_SEGURIDAD)
    assert h.gravedad == "media" and h.rafagas == []


def test_anonimiza_usuarios_de_mensajes_de_seguridad():
    a = Anonimizador(usuarios=["nadie"], equipos=["nada"])
    mensajes = ["(pepe1) REPLACE (pepe1)", "user pepe2 added by ana2 to group sudo",
                "add 'pepe3' to group 'sudo'", "session opened for user root(uid=0) by pepe4(uid=1000)",
                "logname=pepe5 uid=1000", "maria6 : user NOT in sudoers ; TTY=pts/0",
                "(to root) pepe7 on pts/0"]
    limpio = " ".join(a.texto(m) for m in mensajes)
    for nombre in ("pepe1", "pepe2", "ana2", "pepe3", "pepe4", "pepe5", "maria6", "pepe7"):
        assert nombre not in limpio
    assert "root" in limpio


# --- Registros borrados o vaciados ----------------------------------------

def _log(tmp_path, nombre, contenido="", fecha=T0):
    ruta = tmp_path / "var" / "log" / nombre
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text(contenido, encoding="utf-8")
    os.utime(ruta, (fecha.timestamp(), fecha.timestamp()))
    return ruta


def test_auth_log_borrado_con_rotados(tmp_path):
    _log(tmp_path, "auth.log.1", "algo\n")
    [e] = revisar_registros([], raiz=tmp_path)
    assert "/var/log/auth.log no existe" in e["mensaje"]
    [h] = evaluar([e], REGLAS_SEGURIDAD)
    assert h.regla.clave == "log_borrado" and h.por_objeto == {"/var/log/auth.log": 1}


def test_auth_log_vaciado_y_wtmp_vacio(tmp_path):
    _log(tmp_path, "auth.log")
    _log(tmp_path, "wtmp")
    despues = [evento("sudo", "x", fecha=T0 + timedelta(hours=1)),
               evento("systemd-logind", "New session 3 of user pepe.", fecha=T0 + timedelta(hours=2))]
    rutas = sorted(e["mensaje"].split()[2] for e in revisar_registros(despues, raiz=tmp_path))
    assert rutas == ["/var/log/auth.log", "/var/log/wtmp"]


def test_archivos_normales_o_vacios_sin_actividad_no_son_hallazgo(tmp_path):
    _log(tmp_path, "auth.log", "Dec  1 03:00:00 h sshd[1]: algo\n")
    _log(tmp_path, "syslog")                       # vacío, pero sin mensajes después
    _log(tmp_path, "wtmp", "x")
    assert revisar_registros([evento("sudo", "x", fecha=T0 - timedelta(hours=1))],
                             raiz=tmp_path) == []


# --- Comando seguridad ----------------------------------------------------

def test_comando_seguridad(tmp_path, capsys):
    eventos = [fallo_ssh(m) for m in range(6)] + [
        evento("useradd", "new user: name=intruso, UID=1001", fecha=T0 + timedelta(minutes=8)),
        evento("su", "pam_unix(su:session): session opened for user root(uid=0) by pepe(uid=1000)",
               fecha=T0 + timedelta(minutes=9)),
    ]
    datos = [{**e, "fecha": e["fecha"].isoformat()} for e in eventos]
    ruta = tmp_path / "eventos.json"
    ruta.write_text(json.dumps(datos), encoding="utf-8")
    assert main.main(["seguridad", "--desde-archivo", str(ruta)]) == 0
    salida = capsys.readouterr().out
    assert "[ALTA ] Intentos fallidos de inicio de sesión por SSH — 6 veces" in salida
    assert "6 intentos desde 203.0.113.7" in salida
    assert "[ALTA ] Usuario creado" in salida and "[BAJA ] Cambio a root con su" in salida
    assert "Uso responsable" in salida
