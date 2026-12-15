"""Motor de reglas común: las reglas de AWELA y AWELO juntas, sin mezclarse."""

import json
from collections import Counter
from datetime import datetime
from pathlib import Path

import pytest

from padrino.linux.archivo import cargar_eventos as cargar_linux
from padrino.linux.reglas.salud import REGLAS_SALUD as SALUD_LINUX
from padrino.linux.reglas.seguridad import REGLAS_SEGURIDAD as SEGURIDAD_LINUX
from padrino.nucleo import reglas as motor
from padrino.nucleo.evento import desde_json
from padrino.windows.archivo import cargar_eventos as cargar_windows
from padrino.windows.reglas.salud import REGLAS_SALUD as SALUD_WINDOWS
from padrino.windows.reglas.seguridad import REGLAS_SEGURIDAD as SEGURIDAD_WINDOWS

DATOS = Path(__file__).resolve().parents[2] / "datos"
REGLAS_WINDOWS = SALUD_WINDOWS + SEGURIDAD_WINDOWS
REGLAS_LINUX = SALUD_LINUX + SEGURIDAD_LINUX
TODAS = REGLAS_WINDOWS + REGLAS_LINUX


def _regla(**cambios):
    base = dict(clave="prueba", titulo="Prueba", gravedad="media",
                explicacion="", recomendacion="")
    return motor.Regla(**{**base, **cambios})


def _evento(**cambios):
    base = {"fecha": datetime(2026, 12, 1, 10, 0), "plataforma": "linux", "log": "journal",
            "nivel": "error", "fuente": "kernel", "event_id": 0, "equipo": "demo",
            "mensaje": "", "datos": [], "campos": {}}
    return {**base, **cambios}


def _resumen(hallazgos):
    return {(h.regla.clave, tuple(h.plataformas)): (h.gravedad, h.cantidad) for h in hallazgos}


# --- Las reglas heredadas ---------------------------------------------------

def test_cada_regla_heredada_es_de_una_sola_plataforma():
    assert {r.plataformas for r in REGLAS_WINDOWS} == {frozenset({"windows"})}
    assert {r.plataformas for r in REGLAS_LINUX} == {frozenset({"linux"})}


def test_no_hay_claves_repetidas_dentro_de_cada_plataforma():
    for reglas in (REGLAS_WINDOWS, REGLAS_LINUX):
        repetidas = [c for c, n in Counter(r.clave for r in reglas).items() if n > 1]
        assert repetidas == []


# --- Evaluar las dos plataformas juntas -------------------------------------

def test_juntas_dan_lo_mismo_que_por_separado():
    """Evaluar todos los eventos con todas las reglas = la suma de AWELA y AWELO."""
    windows = cargar_windows(DATOS / "windows" / "eventos_ejemplo.json")
    linux = cargar_linux(DATOS / "linux" / "eventos_ejemplo.json")
    por_separado = {**_resumen(motor.evaluar(windows, REGLAS_WINDOWS)),
                    **_resumen(motor.evaluar(linux, REGLAS_LINUX))}
    juntas = _resumen(motor.evaluar(windows + linux, TODAS))
    assert juntas == por_separado
    assert len(juntas) == 21 + 8 + 4 + 23   # 0.3: 8 de Defender y ransomware, 4 de respaldos


def test_juntas_con_el_formato_unico():
    crudos = (DATOS / "windows" / "eventos_ejemplo.json", DATOS / "linux" / "eventos_ejemplo.json")
    eventos = desde_json([e for r in crudos for e in json.loads(r.read_text(encoding="utf-8-sig"))])
    hallazgos = motor.evaluar(eventos, TODAS)
    assert all(len(h.plataformas) == 1 for h in hallazgos)
    claves = Counter(h.regla.clave for h in hallazgos)
    assert claves["inicio_fallido"] == 2          # uno de RDP (Windows) y otro de SSH (Linux)


def test_la_misma_clave_en_dos_plataformas_no_se_junta():
    rdp = _regla(clave="inicio_fallido", ids=frozenset({4625}), plataformas=frozenset({"windows"}))
    ssh = _regla(clave="inicio_fallido", patrones=(r"Failed password",), plataformas=frozenset({"linux"}))
    eventos = [_evento(plataforma="windows", log="Security", event_id=4625, fuente="x"),
               _evento(mensaje="Failed password for root"),
               _evento(mensaje="Failed password for admin")]
    hallazgos = motor.evaluar(eventos, (rdp, ssh))
    assert sorted((h.plataformas[0], h.cantidad) for h in hallazgos) == [("linux", 2), ("windows", 1)]


def test_una_regla_de_linux_no_se_dispara_con_un_evento_de_windows():
    """'disco_lleno' de Linux no tiene fuentes: sin `plataformas` atraparía este evento."""
    disco_lleno = next(r for r in REGLAS_LINUX if r.clave == "disco_lleno")
    assert not disco_lleno.fuentes
    de_windows = _evento(plataforma="windows", log="Application", fuente="MiApp", event_id=1,
                         mensaje="Write failed: No space left on device")
    assert not disco_lleno.coincide(de_windows)
    assert disco_lleno.coincide({**de_windows, "plataforma": "linux", "log": "journal"})
    # Sin la marca de plataforma, sí se habría disparado
    assert motor.Regla(**{**disco_lleno.__dict__, "plataformas": frozenset()}).coincide(de_windows)


def test_evento_de_awela_sin_plataforma_la_toma_del_log():
    regla = _regla(ids=frozenset({41}), plataformas=frozenset({"windows"}))
    sin_plataforma = {k: v for k, v in _evento(log="System", event_id=41).items() if k != "plataforma"}
    assert regla.coincide(sin_plataforma)
    assert motor.plataforma_del_evento(sin_plataforma) == "windows"


# --- Validación de reglas ---------------------------------------------------

@pytest.mark.parametrize("cambios, mensaje", [
    ({"gravedad": "grave"}, "gravedad desconocida"),
    ({"gravedad_umbral": "urgente"}, "gravedad_umbral"),
    ({"plataformas": frozenset({"macos"})}, "plataformas"),
])
def test_reglas_invalidas(cambios, mensaje):
    with pytest.raises(ValueError, match=mensaje):
        _regla(**cambios)


def test_de_plataforma_no_cambia_lo_demas():
    original = _regla(patrones=(r"x",), umbral=(3, 5), gravedad_umbral="alta")
    (marcada,) = motor.de_plataforma("linux", (original,))
    assert marcada.plataformas == frozenset({"linux"})
    assert {**marcada.__dict__, "plataformas": frozenset()} == original.__dict__


# --- Lo heredado de AWELO sigue funcionando ---------------------------------

def test_rafagas_por_grupo_en_el_motor_comun():
    regla = _regla(patrones=(r"from (?P<objeto>\S+)",), umbral=(3, 10), gravedad_umbral="alta",
                   rafagas_por=lambda e: e["mensaje"].split()[-1])
    eventos = ([_evento(fecha=datetime(2026, 12, 1, 10, m), mensaje="fallo from 203.0.113.7") for m in range(3)]
               + [_evento(fecha=datetime(2026, 12, 1, 10, m), mensaje="fallo from 198.51.100.2") for m in range(2)])
    (h,) = motor.evaluar(eventos, (regla,))
    assert h.gravedad == "alta"
    assert [r[0] for r in h.rafagas_por_grupo] == ["203.0.113.7"]   # la otra IP solo tiene 2
    assert h.por_objeto == Counter({"203.0.113.7": 3, "198.51.100.2": 2})
