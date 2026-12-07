from tests.windows.conftest import evento
from padrino.windows.anonimizar import Anonimizador, anonimizar_eventos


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
    original = evento(41, "x", mensaje="hola pepe", equipo="PC-PEPE")
    [copia] = anonimizar_eventos([original], anon())
    assert original["mensaje"] == "hola pepe" and original["equipo"] == "PC-PEPE"
    assert "pepe" not in copia["mensaje"] and copia["equipo"].startswith("EQUIPO_")
