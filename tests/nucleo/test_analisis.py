"""Análisis de un equipo (padrino/nucleo/analisis.py): hallazgos y resumen, sin eventos."""

import json
from datetime import datetime
from pathlib import Path

import pytest

from padrino.linux.archivo import cargar_eventos as cargar_linux
from padrino.linux.arranques import apagados_inesperados
from padrino.linux.reglas.salud import REGLAS_SALUD as SALUD_LINUX
from padrino.linux.reglas.seguridad import REGLAS_SEGURIDAD as SEGURIDAD_LINUX
from padrino.nucleo import analisis as A
from padrino.nucleo.anonimizar import Anonimizador
from padrino.nucleo.reglas import evaluar
from padrino.windows.archivo import cargar_eventos as cargar_windows
from padrino.windows.reglas.salud import REGLAS_SALUD as SALUD_WINDOWS
from padrino.windows.reglas.seguridad import REGLAS_SEGURIDAD as SEGURIDAD_WINDOWS

DATOS = Path(__file__).resolve().parents[2] / "datos"
GENERADO = datetime(2026, 12, 6, 12, 0)


def _ejemplo(plataforma):
    if plataforma == "windows":
        eventos = cargar_windows(DATOS / "windows" / "eventos_ejemplo.json")
        salud, seguridad = evaluar(eventos, SALUD_WINDOWS), evaluar(eventos, SEGURIDAD_WINDOWS)
    else:
        eventos = cargar_linux(DATOS / "linux" / "eventos_ejemplo.json")
        salud = evaluar(eventos + apagados_inesperados(eventos), SALUD_LINUX)
        seguridad = evaluar(eventos, SEGURIDAD_LINUX)
    return eventos, salud, seguridad


def _analisis(plataforma, **opciones):
    eventos, salud, seguridad = _ejemplo(plataforma)
    opciones.setdefault("generado", GENERADO)
    if opciones.get("anonimizar"):
        opciones.setdefault("anonimizador", Anonimizador(usuarios=["pepe"], equipos=["PC-PEPE"]))
    return A.construir(eventos, salud, seguridad, plataforma=plataforma,
                       logs_revisados=["System"], **opciones)


@pytest.fixture(scope="module", params=["windows", "linux"])
def par(request):
    plataforma = request.param
    return plataforma, _ejemplo(plataforma), _analisis(plataforma)


# --- Forma ---------------------------------------------------------------------

def test_tiene_la_forma_del_protocolo(par):
    _, _, a = par
    assert A.validar(a) is a
    assert list(a) == list(A.CAMPOS)
    assert a["formato"] == "padrino-analisis" and a["version_formato"] == 1
    for h in a["hallazgos"]:
        assert list(h) == list(A.CAMPOS_HALLAZGO)


def test_es_json_y_se_lee_igual(par, tmp_path):
    _, _, a = par
    ruta = A.guardar(a, tmp_path / "equipo.json")
    assert A.cargar(ruta) == json.loads(json.dumps(a))


def test_resumen_y_hallazgos_cuadran_con_los_eventos(par):
    plataforma, (eventos, salud, seguridad), a = par
    r = a["resumen"]
    assert r["eventos"] == len(eventos) and sum(r["por_nivel"].values()) == len(eventos)
    assert len(a["hallazgos"]) == len(salud) + len(seguridad) == sum(r["hallazgos"].values())
    assert [h["clave"] for h in a["hallazgos"]] == [h.regla.clave for h in salud + seguridad]
    assert [h["categoria"] for h in a["hallazgos"]] == ["salud"] * len(salud) + ["seguridad"] * len(seguridad)
    assert a["equipo"] == {"windows": "EQUIPO-DEMO", "linux": "servidor-demo"}[plataforma]
    assert a["periodo"]["hasta"] == max(e["fecha"] for e in eventos).isoformat(timespec="seconds")


@pytest.mark.parametrize("plataforma, esperado", [
    # 0.3: +3 altas, +4 medias y +1 baja de Defender y de las señales de ransomware
    ("windows", {"alta": 15, "media": 15, "baja": 3}),    # mismos números que la demo (R.8: +4 respaldos)
    ("linux", {"alta": 11, "media": 10, "baja": 3}),
])
def test_cuenta_por_gravedad_y_semaforo(plataforma, esperado):
    a = _analisis(plataforma)
    assert a["resumen"]["hallazgos"] == esperado and a["resumen"]["estado"] == "rojo"


# --- Los registros no salen del equipo ----------------------------------------

def test_no_lleva_ningun_mensaje_ni_campo_crudo(par):
    _, (eventos, _, _), a = par
    texto = json.dumps(a, ensure_ascii=False)
    mensajes = {e["mensaje"] for e in eventos if len(e["mensaje"]) > 30}
    assert mensajes and not [m for m in mensajes if m in texto]
    assert '"datos"' not in texto and '"campos"' not in texto and '"mensaje"' not in texto


# --- IPs para la correlación entre equipos -------------------------------------

def test_ips_de():
    assert A.ips_de("ana desde 203.0.113.5") == ["203.0.113.5"]
    assert A.ips_de("root desde 2001:db8::7, puerto 22") == ["2001:db8::7"]
    assert A.ips_de("ana (local)") == [] and A.ips_de("conexión 127.0.0.1 y ::1") == []
    assert A.ips_de("versión 10.0") == [] and A.ips_de(None) == []


def test_la_ip_que_ataca_a_los_dos_ejemplos_aparece_en_los_dos():
    """Lo que necesita la correlación (2.3): la misma IP, real, en Windows y en Linux."""
    for plataforma, intentos in (("windows", 18), ("linux", 40)):
        (h,) = [h for h in _analisis(plataforma)["hallazgos"] if h["clave"] == "inicio_fallido"]
        assert {ip: n for ip, n, *_ in h["ips"]}["203.0.113.45"] == intentos


def test_rafagas_con_grupo_inicio_fin_y_cantidad():
    (h,) = [h for h in _analisis("linux")["hallazgos"] if h["clave"] == "inicio_fallido"]
    assert h["gravedad"] == "alta"
    assert [(r["grupo"], r["cantidad"]) for r in h["rafagas"]] == [("198.51.100.77", 12), ("203.0.113.45", 40)]
    assert all(r["inicio"] <= r["fin"] for r in h["rafagas"])


# --- Anonimizado: para compartir fuera -----------------------------------------

@pytest.mark.parametrize("plataforma", ["windows", "linux"])
def test_anonimizado_oculta_equipo_cuentas_e_ips(plataforma):
    real, anon = _analisis(plataforma), _analisis(plataforma, anonimizar=True)
    assert anon["anonimizado"] is True and real["anonimizado"] is False
    assert anon["equipo"] == "EQUIPO_1"
    texto = json.dumps(anon, ensure_ascii=False)
    for h in real["hallazgos"]:
        for ip, *_ in h["ips"]:
            assert ip not in texto
    for cuenta in ("ana", "luis", "soporte", "soporte2", "oracle", "invitado", "administrador"):
        assert f'"{cuenta}"' not in texto and f'"{cuenta} ' not in texto, cuenta
    assert real["equipo"] not in texto
    # Lo que no identifica a nadie se conserva: conteos, gravedades, claves
    assert [(h["clave"], h["gravedad"], h["cantidad"]) for h in anon["hallazgos"]] == \
           [(h["clave"], h["gravedad"], h["cantidad"]) for h in real["hallazgos"]]


def test_anonimizado_usa_los_mismos_marcadores_en_objetos_ips_y_rafagas():
    (h,) = [h for h in _analisis("linux", anonimizar=True)["hallazgos"] if h["clave"] == "inicio_fallido"]
    grupos = {r["grupo"] for r in h["rafagas"]}
    ips = {ip for ip, *_ in h["ips"]}
    assert grupos <= ips and all(g.startswith("IP_") for g in grupos)
    assert any(o.startswith("root desde IP_") for o, *_ in h["objetos"])   # root se deja ver


# --- Validación ----------------------------------------------------------------

@pytest.mark.parametrize("cambio, mensaje", [
    (lambda a: a.update(formato="otro"), "no es un análisis"),
    (lambda a: a.update(version_formato=2), "lee hasta la 1"),
    (lambda a: a.pop("hallazgos"), "faltan campos: hallazgos"),
    (lambda a: a.update(plataforma="macos"), "plataforma desconocida"),
    (lambda a: a["resumen"].update(estado="azul"), "rojo, ambar o verde"),
    (lambda a: a["hallazgos"][0].pop("ips"), "faltan campos: ips"),
    (lambda a: a["hallazgos"][0].update(gravedad="extrema"), "gravedad o categoría"),
    (lambda a: a["hallazgos"][0].update(objetos=[["ana", 1]]), r"\[nombre, veces, primero, ultimo\]"),
    (lambda a: a["hallazgos"][0].update(ips=[["1.2.3.4", "2", "x", "y"]]), "elemento de ips"),
])
def test_validar_rechaza_lo_que_no_es_del_protocolo(cambio, mensaje):
    a = json.loads(json.dumps(_analisis("windows")))
    cambio(a)
    with pytest.raises(A.AnalisisInvalido, match=mensaje):
        A.validar(a)


def test_cargar_un_archivo_que_no_es_json(tmp_path):
    ruta = tmp_path / "x.json"
    ruta.write_text("<html>", encoding="utf-8")
    with pytest.raises(A.AnalisisInvalido, match="JSON"):
        A.cargar(ruta)


def test_plataforma_invalida_al_construir():
    with pytest.raises(ValueError):
        A.construir([], [], [], plataforma="macos")


def test_equipo_sin_eventos_y_estado_verde():
    a = A.construir([], [], [], plataforma="linux", equipo="vacio.example", generado=GENERADO)
    assert a["equipo"] == "vacio.example" and a["resumen"]["estado"] == "verde"
    assert a["periodo"] == {"desde": None, "hasta": None}


def test_ruta_por_defecto_sin_caracteres_raros():
    a = A.construir([], [], [], plataforma="windows", equipo="PC de Ana/1", generado=GENERADO)
    assert A.ruta_por_defecto(a).name == "analisis_PC_de_Ana_1_20261206_1200.json"


def test_resumen_en_texto():
    texto = A.resumen_en_texto(_analisis("linux"), "salidas/x.json")
    assert "Análisis de servidor-demo (Linux)" in texto and "11 de gravedad alta" in texto
    assert "203.0.113.45" in texto and "SIN anonimizar" in texto
    assert "no se puede unir" in A.resumen_en_texto(_analisis("linux", anonimizar=True), "x.json")


def test_cada_objeto_e_ip_lleva_veces_y_su_primera_y_ultima_fecha():
    """Lo que necesita la correlación para saber si pasó "el mismo día" en dos equipos."""
    eventos, _, seguridad = _ejemplo("linux")
    (h,) = [h for h in seguridad if h.regla.clave == "inicio_fallido"]
    (a,) = [x for x in _analisis("linux")["hallazgos"] if x["clave"] == "inicio_fallido"]
    for objeto, veces, primero, ultimo in a["objetos"]:
        fechas = [e["fecha"] for e in h.eventos if (h.regla.objeto(e) or "").lower() == objeto.lower()]
        assert veces == len(fechas) == h.por_objeto[objeto]
        assert (primero, ultimo) == (min(fechas).isoformat(timespec="seconds"),
                                     max(fechas).isoformat(timespec="seconds"))
    ip, veces, primero, ultimo = [x for x in a["ips"] if x[0] == "203.0.113.45"][0]
    fechas = [e["fecha"] for e in h.eventos if "203.0.113.45" in (h.regla.objeto(e) or "")]
    assert veces == len(fechas) == 40
    assert (primero, ultimo) == (min(fechas).isoformat(timespec="seconds"),
                                 max(fechas).isoformat(timespec="seconds"))
    assert sum(n for _, n, *_ in a["objetos"]) == sum(h.por_objeto.values())
