"""Anonimización común: los patrones de Windows y de Linux, en eventos de las dos plataformas."""

from datetime import datetime

import pytest

from padrino.linux.anonimizar import Anonimizador as AnonimizadorLinux
from padrino.nucleo.anonimizar import Anonimizador, anonimizar_eventos
from padrino.windows.anonimizar import Anonimizador as AnonimizadorWindows


@pytest.fixture
def anon():
    return Anonimizador(usuarios=["pepe"], equipos=["PC-PEPE"])


def _evento(plataforma, mensaje, **extra):
    log = "Security" if plataforma == "windows" else "journal"
    return {"fecha": datetime(2026, 12, 1, 10, 0), "plataforma": plataforma, "log": log,
            "nivel": "info", "fuente": "x", "event_id": 0, "equipo": "servidor-1",
            "mensaje": mensaje, "datos": [], "campos": {}, **extra}


def test_windows_y_linux_usan_el_mismo_anonimizador():
    assert AnonimizadorWindows is AnonimizadorLinux is Anonimizador


# --- Patrones de una plataforma en eventos de la otra -----------------------

@pytest.mark.parametrize("plataforma, mensaje, oculto, esperado", [
    # Windows con datos de estilo Linux
    ("windows", r"Abrió \\wsl$\Ubuntu/home/maria/notas.txt", "maria", "/home/USUARIO_"),
    ("windows", "Conexión desde fe80::1c2b:3a4d:5e6f:7a8b%12", "fe80::", "IP_"),
    ("windows", "Adaptador 00:1A:2B:3C:4D:5E conectado", "00:1A", "MAC_"),
    # Linux con datos de estilo Windows
    ("linux", r"smbd: abrió C:\Users\maria\Documentos", "maria", r"C:\Users\USUARIO_"),
    ("linux", "winbind: SID S-1-5-21-1111-2222-3333-1001", "S-1-5-21", "SID_"),
    ("linux", "Account Name:\tmaria", "maria", "USUARIO_"),
])
def test_patrones_cruzados(anon, plataforma, mensaje, oculto, esperado):
    resultado = anon.evento(_evento(plataforma, mensaje))["mensaje"]
    assert oculto not in resultado
    assert esperado in resultado


def test_la_misma_ip_tiene_el_mismo_marcador_en_las_dos_plataformas(anon):
    """Base de la correlación entre equipos (fase 2): un atacante, un solo marcador."""
    rdp = anon.evento(_evento("windows", "Source Network Address: 203.0.113.7"))
    ssh = anon.evento(_evento("linux", "Failed password for root from 203.0.113.7 port 4000 ssh2"))
    assert "IP_1" in rdp["mensaje"] and "IP_1" in ssh["mensaje"]
    assert "203.0.113.7" not in rdp["mensaje"] + ssh["mensaje"]


def test_el_mismo_usuario_tiene_el_mismo_marcador_en_las_dos_plataformas(anon):
    win = anon.evento(_evento("windows", r"Perfil C:\Users\maria cargado"))
    lin = anon.evento(_evento("linux", "Accepted publickey for maria from 198.51.100.4 port 22 ssh2"))
    marcador = anon.marcador("USUARIO", "maria")                       # ya asignado: no crea otro
    assert win["mensaje"] == "Perfil C:\\Users\\" + marcador + " cargado"
    assert lin["mensaje"].startswith(f"Accepted publickey for {marcador} from IP_")


# --- Lo que no sale en la copia ---------------------------------------------

def test_la_copia_no_lleva_datos_crudos_ni_campos(anon):
    original = _evento("windows", "Inicio fallido", datos=["maria", "203.0.113.7"],
                       campos={"uid": "1000"})
    copia = anon.evento(original)
    assert "datos" not in copia and "campos" not in copia
    assert original["datos"] == ["maria", "203.0.113.7"]          # el original no cambia
    assert original["equipo"] == "servidor-1"


def test_equipo_del_evento_se_oculta_tambien_en_el_mensaje(anon):
    copia = anon.evento(_evento("windows", "Reinicio de servidor-1 programado"))
    assert copia["equipo"].startswith("EQUIPO_")
    assert copia["mensaje"] == f"Reinicio de {copia['equipo']} programado"


# --- Lo que se deja visible a propósito -------------------------------------

@pytest.mark.parametrize("plataforma, mensaje", [
    ("windows", "The program foo.exe version 1.2.3.4-beta stopped"),   # versión, no IP
    ("windows", "Conexión a 127.0.0.1 y a ::1"),                       # direcciones locales
    ("linux", "Failed password for root from ::1 port 22 ssh2"),        # root es igual en todos
    ("linux", "Started getty@tty1.service"),                            # parece correo, no lo es
])
def test_se_deja_visible(anon, plataforma, mensaje):
    assert anon.evento(_evento(plataforma, mensaje))["mensaje"] == mensaje


def test_anonimizar_eventos_mezclados_es_consistente():
    eventos = [_evento("windows", "desde 203.0.113.7"), _evento("linux", "from 203.0.113.7")]
    resultado = anonimizar_eventos(eventos, Anonimizador(usuarios=["x"], equipos=["y"]))
    assert [e["mensaje"] for e in resultado] == ["desde IP_1", "from IP_1"]
    assert {e["equipo"] for e in resultado} == {"EQUIPO_1"}           # el mismo equipo, un marcador


# --- Objetos de los hallazgos ------------------------------------------------

@pytest.mark.parametrize("clave, objeto, esperado", [
    ("inicio_fallido", "ana desde 203.0.113.5", "USUARIO_1 desde IP_1"),
    ("inicio_fallido", "ana (local)", "USUARIO_1 (local)"),
    ("inicio_remoto", "luis desde 2001:db8::7", "USUARIO_1 desde IP_1"),
    ("inicio_root_remoto", "root desde 203.0.113.5", "root desde IP_1"),
    ("usuario_creado", "soporte2", "USUARIO_1"),
    ("sudo_fallido", "pepe", "USUARIO_1"),
    ("admin_agregado", "S-1-5-21-1000-2000-3000-1005", "SID_1"),
    ("cuenta_bloqueada", "Administrador", "USUARIO_1"),
    ("su_root", "nobody", "nobody"),
    # Reglas cuyo objeto no es una cuenta: solo los patrones de siempre
    ("servicio_caido", "nginx", "nginx"),
    ("log_borrado", "/home/pepe/.bash_history", "/home/USUARIO_1/.bash_history"),
    ("disco_sector", r"\Device\Harddisk1\DR1", r"\Device\Harddisk1\DR1"),
])
def test_objeto(anon, clave, objeto, esperado):
    assert anon.objeto(clave, objeto) == esperado


def test_objeto_y_mensaje_comparten_marcadores(anon):
    """La misma cuenta es el mismo USUARIO_n en el objeto y en el mensaje del evento."""
    marcador = anon.objeto("inicio_fallido", "luis desde 203.0.113.5")
    assert anon.texto("Failed password for luis from 203.0.113.5 port 22 ssh2") == \
        "Failed password for USUARIO_1 from IP_1 port 22 ssh2"
    assert marcador == "USUARIO_1 desde IP_1"


def test_las_claves_con_cuenta_existen_en_el_catalogo():
    from padrino.nucleo.anonimizar import CLAVES_CON_CUENTA
    from padrino.nucleo.catalogo import CATALOGO
    assert CLAVES_CON_CUENTA <= set(CATALOGO)
