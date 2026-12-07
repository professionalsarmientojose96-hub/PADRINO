from tests.linux.conftest import evento
from padrino.linux.anonimizar import Anonimizador, anonimizar_eventos


def anon():
    return Anonimizador(usuarios=["pepe"], equipos=["PC-PEPE"])


def test_marcadores_consistentes():
    a = anon()
    assert a.marcador("USUARIO", "pepe") == a.marcador("USUARIO", "pepe")
    assert a.marcador("IP", "10.0.0.5") != a.marcador("IP", "10.0.0.6")


def test_oculta_usuario_equipo_ruta_ip_correo_y_sid():
    texto = (r"pepe inició en PC-PEPE desde 10.1.2.3, archivo C:\Users\pepe\doc.txt, "
             "correo pepe@ejemplo.com, SID S-1-5-21-1111-2222-3333-1001")
    limpio = anon().texto(texto)
    for dato in ("pepe", "PC-PEPE", "10.1.2.3", "ejemplo.com", "S-1-5-21-1111"):
        assert dato not in limpio
    assert "USUARIO_" in limpio and "EQUIPO_" in limpio and "IP_" in limpio


def test_respeta_ips_genericas():
    assert "127.0.0.1" in anon().texto("conexión local 127.0.0.1")


def test_oculta_campos_de_cuenta_en_mensajes_de_seguridad():
    limpio = anon().texto("Nombre de cuenta:\tmaria\nAccount Name: juan")
    assert "maria" not in limpio and "juan" not in limpio


def test_anonimizar_eventos_no_modifica_el_original():
    original = evento("x", mensaje="hola pepe", equipo="PC-PEPE")
    [copia] = anonimizar_eventos([original], anon())
    assert original["mensaje"] == "hola pepe" and original["equipo"] == "PC-PEPE"
    assert "pepe" not in copia["mensaje"] and copia["equipo"].startswith("EQUIPO_")


# --- Formatos de Linux ------------------------------------------------------

def test_oculta_rutas_home_y_usuario_arroba_equipo():
    limpio = anon().texto("pepe@PC-PEPE:~$ cat /home/maria/.bashrc")
    assert "pepe" not in limpio and "PC-PEPE" not in limpio and "maria" not in limpio
    assert "/home/USUARIO_" in limpio


def test_oculta_usuarios_de_sshd_pam_y_sudo():
    mensajes = [
        "Failed password for invalid user admin1 from 203.0.113.7 port 4242 ssh2",
        "Invalid user oracle2 from 198.51.100.4 port 22",
        "Accepted publickey for luis3 from 192.0.2.10 port 5000 ssh2",
        "pam_unix(login:session): session opened for user ana4(uid=1000) by (uid=0)",
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 rhost=x user=beto5",
        "    carla6 : TTY=pts/0 ; PWD=/tmp ; USER=dani7 ; COMMAND=/usr/bin/ls",
        "new user: name=eva8, UID=1001, GID=1001",
    ]
    a = anon()
    limpio = " ".join(a.texto(m) for m in mensajes)
    for nombre in ("admin1", "oracle2", "luis3", "ana4", "beto5", "carla6", "dani7", "eva8"):
        assert nombre not in limpio
    for ip in ("203.0.113.7", "198.51.100.4", "192.0.2.10"):
        assert ip not in limpio


def test_root_queda_visible():
    limpio = anon().texto("Failed password for root from 203.0.113.7 port 22 ssh2")
    assert "for root from IP_" in limpio


def test_ipv6_y_mac():
    limpio = anon().texto("conexión de 2001:db8::25 y fe80::1%eth0, MAC 00:15:5d:aa:bb:cc, "
                          "local ::1 a las 23:13:10")
    assert "2001:db8" not in limpio and "fe80" not in limpio and "00:15:5d" not in limpio
    assert "MAC_1" in limpio and "::1" in limpio and "23:13:10" in limpio


def test_no_confunde_unidades_de_systemd():
    limpio = anon().texto("Started getty@tty1.service y user@1000.service")
    assert "getty@tty1.service" in limpio and "user@1000.service" in limpio


def test_equipo_del_evento_se_oculta_en_el_mensaje_y_campos_no_salen():
    original = evento("sshd", mensaje="servidor-remoto: reinicio", equipo="servidor-remoto")
    original["campos"] = {"uid": "1000"}
    [copia] = anonimizar_eventos([original], anon())
    assert "servidor-remoto" not in copia["mensaje"] and "campos" not in copia


def test_versiones_y_palabras_que_no_son_usuarios():
    a = anon()
    limpio = a.texto("WSL version 2.6.1.0 · Linux 6.6.87.2-microsoft-standard-WSL2 · "
                     "Timed out waiting for user session for uid=1000")
    assert "2.6.1.0" in limpio and "6.6.87.2-microsoft" in limpio and "user session" in limpio
    assert "IP_1" in a.texto("desde 203.0.113.50 puerto 22")
