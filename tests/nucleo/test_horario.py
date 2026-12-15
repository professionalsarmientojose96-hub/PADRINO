"""Actividad fuera de horario (R.7): el horario, la regla derivada y el CLI."""

import json
from datetime import datetime, time

import pytest

from padrino import main as padrino
from padrino.linux.reglas.seguridad import REGLAS_SEGURIDAD as SEGURIDAD_LINUX
from padrino.nucleo import horario
from padrino.nucleo.analisis import construir
from padrino.nucleo.anonimizar import Anonimizador
from padrino.nucleo.horario import HorarioInvalido, con_fuera_de_horario, parsear
from padrino.nucleo.reglas import evaluar
from padrino.windows.reglas.seguridad import REGLAS_SEGURIDAD as SEGURIDAD_WINDOWS
from tests.test_main import EJEMPLO_LINUX, EJEMPLO_WINDOWS

# 2026-12-14 es lunes
LUNES, VIERNES, SABADO, DOMINGO = 14, 18, 19, 20


def _f(dia, hora, minuto=0):
    return datetime(2026, 12, dia, hora, minuto)


# --- El horario -------------------------------------------------------------

@pytest.mark.parametrize("texto, dias, inicio, fin, descripcion", [
    ("L-V 8-19", {0, 1, 2, 3, 4}, time(8), time(19), "de lunes a viernes, 08:00 a 19:00"),
    ("8-19", {0, 1, 2, 3, 4}, time(8), time(19), "de lunes a viernes, 08:00 a 19:00"),
    ("l-s 8:30-18:30", {0, 1, 2, 3, 4, 5}, time(8, 30), time(18, 30), "de lunes a sábado, 08:30 a 18:30"),
    ("8-19 L-V", {0, 1, 2, 3, 4}, time(8), time(19), "de lunes a viernes, 08:00 a 19:00"),
    ("L,X,V 9-14", {0, 2, 4}, time(9), time(14), "lunes, miércoles, viernes, 09:00 a 14:00"),
    ("V-L 16-2", {4, 5, 6, 0}, time(16), time(2), "de viernes a lunes, 16:00 a 02:00"),
    ("L-D 0-24", set(range(7)), time(0), time(0), "todos los días, 00:00 a 24:00"),
    ("L-V,S 8-14", {0, 1, 2, 3, 4, 5}, time(8), time(14), "de lunes a sábado, 08:00 a 14:00"),
])
def test_entiende_el_horario(texto, dias, inicio, fin, descripcion):
    h = parsear(texto)
    assert (set(h.dias), h.inicio, h.fin, h.texto) == (dias, inicio, fin, descripcion)


@pytest.mark.parametrize("texto", ["", "L-V", "8-19 9-10", "L-V M 8-19", "L-Q 8-19", "L--V 8-19",
                                   "L-V 8-25", "L-V 8:60-19", "24-8", "L-V 8-8", "0-0", "L-V 8a19"])
def test_rechaza_lo_que_no_entiende(texto):
    with pytest.raises(HorarioInvalido):
        parsear(texto)


def test_los_bordes_del_horario():
    h = parsear("L-V 8-19")
    assert h.dentro(_f(LUNES, 8)) and h.dentro(_f(LUNES, 18, 59))
    assert not h.dentro(_f(LUNES, 7, 59)) and not h.dentro(_f(LUNES, 19))       # 19:00 ya es fuera
    assert not h.dentro(_f(SABADO, 10)) and not h.dentro(_f(DOMINGO, 10))


def test_un_turno_que_cruza_la_medianoche_es_del_dia_en_que_empezo():
    h = parsear("V-S 16-2")                       # viernes y sábado de 16:00 a 02:00
    assert h.dentro(_f(VIERNES, 16)) and not h.dentro(_f(VIERNES, 15, 59))
    assert h.dentro(_f(VIERNES, 23))
    assert h.dentro(_f(SABADO, 1, 30))            # madrugada del sábado: turno del viernes
    assert h.dentro(_f(DOMINGO, 1, 59))           # madrugada del domingo: turno del sábado
    assert not h.dentro(_f(DOMINGO, 2))
    assert not h.dentro(_f(DOMINGO, 17))          # el domingo no hay turno
    assert not h.dentro(_f(SABADO, 15, 59))
    assert not h.dentro(_f(LUNES, 1))             # la madrugada del lunes sería turno del domingo


def test_todo_el_dia_solo_cuentan_los_dias():
    h = parsear("L-V 0-24")
    assert h.dentro(_f(LUNES, 0)) and h.dentro(_f(LUNES, 23, 59))
    assert not h.dentro(_f(SABADO, 12))


def test_hasta_la_medianoche():
    h = parsear("L-V 16-24")
    assert h.dentro(_f(VIERNES, 23, 59)) and not h.dentro(_f(VIERNES, 15, 59))
    assert not h.dentro(_f(SABADO, 0, 30))        # pasada la medianoche ya no es el turno
    assert parsear("L-V 16-0") == h


def test_la_opcion_de_argparse_da_el_mensaje_en_espanol():
    import argparse

    assert horario.opcion("L-V 8-19") == parsear("L-V 8-19")
    with pytest.raises(argparse.ArgumentTypeError, match="días inválidos"):
        horario.opcion("L-Q 8-19")


# --- La regla derivada -------------------------------------------------------

def _win(fecha, event_id, **datos):
    lista = [""] * 19
    for posicion, valor in datos.items():
        lista[int(posicion[1:])] = valor
    return {"fecha": fecha, "log": "Security", "event_id": event_id, "nivel": "info", "mensaje": "",
            "fuente": "Microsoft-Windows-Security-Auditing", "datos": lista, "plataforma": "windows"}


def _remoto(fecha, cuenta="ana", ip="203.0.113.7"):
    return _win(fecha, 4624, d5=cuenta, d8="10", d18=ip)


def _linux(fecha, mensaje, fuente="sshd"):
    return {"fecha": fecha, "log": "journald", "fuente": fuente, "nivel": "info", "mensaje": mensaje,
            "plataforma": "linux"}


def _fuera(hallazgos):
    return [h for h in hallazgos if h.regla.clave == "fuera_de_horario"]


def test_windows_junta_lo_de_fuera_y_no_le_quita_eventos_a_las_demas():
    eventos = [
        _remoto(_f(SABADO, 10)),                                     # fuera
        _remoto(_f(LUNES, 10), cuenta="luis"),                       # dentro
        _remoto(_f(LUNES, 22), cuenta="luis"),                       # fuera
        _win(_f(DOMINGO, 3), 4720, d0="soporte2"),                   # cuenta creada, fuera
        _win(_f(DOMINGO, 3, 5), 4732, d0="soporte2", d4="S-1-5-32-544"),   # a administradores, fuera
        _win(_f(DOMINGO, 3, 6), 4732, d0="soporte2", d4="S-1-5-32-555"),   # otro grupo: no cuenta
        _win(_f(DOMINGO, 4), 4625, d5="ana"),                        # inicio fallido: no cuenta
    ]
    normales = evaluar(eventos, SEGURIDAD_WINDOWS)
    todos = con_fuera_de_horario(normales, eventos, SEGURIDAD_WINDOWS, parsear("L-V 8-19"), "windows")
    [h] = _fuera(todos)
    assert h.cantidad == 4 and h.gravedad == "alta" and h.plataformas == ["windows"]
    assert dict(h.por_objeto) == {"Inicio remoto: ana desde 203.0.113.7": 1,
                                  "Inicio remoto: luis desde 203.0.113.7": 1,
                                  "Usuario creado: soporte2": 1,
                                  "Agregado a administradores: soporte2": 1}
    assert "de lunes a viernes, 08:00 a 19:00" in h.regla.explicacion
    # los hallazgos de siempre siguen iguales (el inicio remoto del lunes a las 10 incluido)
    assert [(x.regla.clave, x.cantidad) for x in todos if x is not h] == \
        [(x.regla.clave, x.cantidad) for x in normales]
    assert {x.regla.clave: x.cantidad for x in normales}["inicio_remoto"] == 3


def test_sin_horario_o_sin_nada_fuera_no_cambia_nada():
    eventos = [_remoto(_f(LUNES, 10))]
    normales = evaluar(eventos, SEGURIDAD_WINDOWS)
    assert con_fuera_de_horario(normales, eventos, SEGURIDAD_WINDOWS, None, "windows") == normales
    assert con_fuera_de_horario(normales, eventos, SEGURIDAD_WINDOWS, parsear("8-19"), "windows") == normales


def test_va_en_orden_de_gravedad():
    eventos = [_remoto(_f(LUNES, 10)), _remoto(_f(LUNES, 11)), _remoto(_f(SABADO, 10))]
    todos = con_fuera_de_horario(evaluar(eventos, SEGURIDAD_WINDOWS), eventos, SEGURIDAD_WINDOWS,
                                 parsear("8-19"), "windows")
    assert [h.regla.clave for h in todos] == ["fuera_de_horario", "inicio_remoto"]


def test_linux_usa_la_misma_regla_que_le_toca_al_evento():
    """root por SSH es 'inicio_root_remoto' (va antes que 'inicio_remoto'): se nombra así."""
    eventos = [
        _linux(_f(SABADO, 3), "Accepted publickey for root from 203.0.113.45 port 50122 ssh2"),
        _linux(_f(SABADO, 3, 1), "Accepted password for ana from 198.51.100.8 port 50123 ssh2"),
        _linux(_f(SABADO, 3, 2), "new user: name=soporte, UID=1002, GID=1002", fuente="useradd"),
        _linux(_f(SABADO, 3, 3), "add 'soporte' to group 'sudo'", fuente="usermod"),
        _linux(_f(SABADO, 3, 4), "Failed password for ana from 198.51.100.8 port 50124 ssh2"),
        _linux(_f(LUNES, 10), "Accepted password for ana from 198.51.100.8 port 50125 ssh2"),
    ]
    todos = con_fuera_de_horario(evaluar(eventos, SEGURIDAD_LINUX), eventos, SEGURIDAD_LINUX,
                                 parsear("L-V 8-19"), "linux")
    [h] = _fuera(todos)
    assert dict(h.por_objeto) == {"Inicio remoto como root: root desde 203.0.113.45": 1,
                                  "Inicio remoto: ana desde 198.51.100.8": 1,
                                  "Usuario creado: soporte": 1,
                                  "Agregado a administradores: soporte": 1}


def test_sin_cuenta_en_el_evento_queda_la_etiqueta_sola():
    regla = horario.regla_fuera_de_horario(parsear("8-19"), SEGURIDAD_WINDOWS, "windows")
    sin_nombre = _win(_f(SABADO, 3), 4720)               # Windows dejó vacía la cuenta
    assert regla.coincide(sin_nombre) and regla.objeto(sin_nombre) == "Usuario creado"


@pytest.mark.parametrize("plataforma, reglas", [("windows", SEGURIDAD_WINDOWS), ("linux", SEGURIDAD_LINUX)])
def test_la_regla_coincide_con_el_catalogo(plataforma, reglas):
    from padrino.nucleo.catalogo import entrada, verificar

    regla = horario.regla_fuera_de_horario(parsear("8-19"), reglas, plataforma)
    verificar(regla, plataforma, "seguridad")
    assert entrada("fuera_de_horario").derivada
    assert set(horario.ETIQUETAS) <= {r.clave for r in SEGURIDAD_WINDOWS + SEGURIDAD_LINUX}


# --- Anonimizar y análisis ---------------------------------------------------

def test_al_anonimizar_se_oculta_la_cuenta_y_queda_la_etiqueta():
    a = Anonimizador()
    remota = a.objeto("fuera_de_horario", "Inicio remoto: ana desde 203.0.113.7")
    assert remota.startswith("Inicio remoto: USUARIO_") and "ana" not in remota and "203.0.113.7" not in remota
    assert a.objeto("fuera_de_horario", "Usuario creado: ana").split(": ")[1] == remota.split(": ")[1].split()[0]
    assert a.objeto("fuera_de_horario", "Usuario creado") == "Usuario creado"
    assert a.objeto("fuera_de_horario", "Inicio remoto como root: root desde 203.0.113.9").startswith(
        "Inicio remoto como root: root desde IP_")
    assert "luis" not in a.objeto("fuera_de_horario", "otra cosa: luis")    # etiqueta desconocida: cuenta


def test_el_analisis_anonimizado_no_lleva_cuentas_ni_ips():
    eventos = [_remoto(_f(SABADO, 10)), _win(_f(DOMINGO, 3), 4720, d0="soporte2")]
    seguridad = con_fuera_de_horario(evaluar(eventos, SEGURIDAD_WINDOWS), eventos, SEGURIDAD_WINDOWS,
                                     parsear("8-19"), "windows")
    a = construir(eventos, [], seguridad, plataforma="windows", equipo="PC", anonimizar=True)
    [h] = [x for x in a["hallazgos"] if x["clave"] == "fuera_de_horario"]
    texto = json.dumps(h)
    assert "ana" not in texto and "soporte2" not in texto and "203.0.113.7" not in texto
    assert h["gravedad"] == "alta" and h["cantidad"] == 2 and len(h["ips"]) == 1


# --- CLI con los datos de ejemplo ---------------------------------------------
# Lo que debe salir lo contó aparte un script que no usa padrino: en el ejemplo de Windows,
# un Escritorio remoto el domingo 29/11 a las 15:18; en el de Linux, root por SSH, una cuenta
# nueva y esa cuenta agregada a sudo la madrugada del 27/11.

@pytest.mark.parametrize("archivo, cantidad", [(EJEMPLO_WINDOWS, 1), (EJEMPLO_LINUX, 3)])
def test_analizar_con_horario(archivo, cantidad, tmp_path):
    salida = tmp_path / "a.json"
    assert padrino.main(["analizar", "--desde-archivo", str(archivo), "--dias", "0",
                         "--horario", "L-V 8-19", "--salida", str(salida)]) == 0
    hallazgos = json.loads(salida.read_text(encoding="utf-8"))["hallazgos"]
    assert [h["cantidad"] for h in hallazgos if h["clave"] == "fuera_de_horario"] == [cantidad]

    assert padrino.main(["analizar", "--desde-archivo", str(archivo), "--dias", "0",
                         "--salida", str(salida)]) == 0
    assert "fuera_de_horario" not in salida.read_text(encoding="utf-8")


@pytest.mark.parametrize("archivo", [EJEMPLO_WINDOWS, EJEMPLO_LINUX])
def test_seguridad_y_reporte_con_horario(archivo, tmp_path, capsys):
    assert padrino.main(["seguridad", "--desde-archivo", str(archivo), "--dias", "0",
                         "--horario", "L-V 8-19"]) == 0
    assert "Actividad fuera de horario" in capsys.readouterr().out
    pagina = tmp_path / "r.html"
    assert padrino.main(["reporte", "--desde-archivo", str(archivo), "--dias", "0",
                         "--horario", "L-V 8-19", "--salida", str(pagina)]) == 0
    assert "Actividad fuera de horario" in pagina.read_text(encoding="utf-8")


@pytest.mark.parametrize("archivo", [EJEMPLO_WINDOWS, EJEMPLO_LINUX])
def test_horario_invalido_explica_el_error(archivo, capsys):
    assert padrino.main(["seguridad", "--desde-archivo", str(archivo), "--horario", "L-Q 8-19"]) == 2
    assert "días inválidos" in capsys.readouterr().err
