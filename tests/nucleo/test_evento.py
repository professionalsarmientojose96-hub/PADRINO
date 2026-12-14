"""Formato único de evento: conversión desde AWELA y AWELO sin perder nada."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from padrino.linux.archivo import cargar_eventos as cargar_linux
from padrino.linux.lectores.archivos import interpretar_linea
from padrino.linux.lectores.journald import a_diccionario as desde_journal
from padrino.nucleo import evento as ev
from padrino.windows.archivo import cargar_eventos as cargar_windows

DATOS = Path(__file__).resolve().parents[2] / "datos"
EJEMPLO_WINDOWS = DATOS / "windows" / "eventos_ejemplo.json"
EJEMPLO_LINUX = DATOS / "linux" / "eventos_ejemplo.json"


def _awela(**cambios):
    base = {"fecha": datetime(2026, 11, 30, 23, 18, 49), "log": "Security",
            "nivel": "auditoria_fallo", "fuente": "Microsoft-Windows-Security-Auditing",
            "event_id": 4625, "equipo": "EQUIPO-DEMO", "mensaje": "Error de inicio de sesión.",
            "datos": ["-", "prueba", None, "203.0.113.7"]}
    return {**base, **cambios}


# --- Llaves y tipos --------------------------------------------------------

def test_tiene_exactamente_las_llaves_del_formato():
    assert tuple(ev.desde_awela(_awela())) == ev.CAMPOS


def test_awela_recibe_plataforma_y_campos_vacios():
    e = ev.desde_awela(_awela())
    assert e["plataforma"] == "windows"
    assert e["campos"] == {}
    assert e["datos"] == ["-", "prueba", "", "203.0.113.7"]   # None → "" como en el lector


def test_no_modifica_el_evento_original():
    original = _awela()
    copia = dict(original)
    resultado = ev.desde_awela(original)
    resultado["datos"].append("x")
    assert original == copia


def test_journal_conserva_campos_y_plataforma():
    entrada = {"__REALTIME_TIMESTAMP": "1764556233000000", "PRIORITY": "3",
               "SYSLOG_IDENTIFIER": "sshd", "_HOSTNAME": "servidor-demo",
               "MESSAGE": "error: kex_exchange_identification", "_PID": "42",
               "_BOOT_ID": "abc", "_SYSTEMD_UNIT": "ssh.service"}
    crudo = desde_journal(entrada)
    e = ev.desde_awelo(crudo)
    assert e == crudo                                       # ya venía en el formato único
    assert e["campos"]["arranque"] == "abc"
    assert e["nivel"] == "error"


def test_linea_de_auth_log():
    crudo = interpretar_linea("Dec  3 23:13:48 equipo sshd[123]: Failed password for root",
                              "auth", datetime(2026, 12, 4))
    e = ev.normalizar(crudo)
    assert (e["plataforma"], e["log"], e["fuente"], e["campos"]) == ("linux", "auth", "sshd", {"pid": "123"})
    assert e["fecha"] == datetime(2026, 12, 3, 23, 13, 48)


# --- Plataforma ------------------------------------------------------------

@pytest.mark.parametrize("log, esperada", [
    ("System", "windows"), ("security", "windows"), ("Microsoft-Windows-Sysmon/Operational", "windows"),
    ("journal", "linux"), ("auth", "linux"), ("/var/log/nginx/error.log", "linux"),
    ("algo-raro", None), ("", None),
])
def test_plataforma_de_log(log, esperada):
    assert ev.plataforma_de_log(log) == esperada


def test_deduce_plataforma_si_no_viene():
    e = ev.normalizar({"fecha": "2026-12-01T10:00:00", "log": "journal"})
    assert e["plataforma"] == "linux"


def test_la_plataforma_explicita_gana():
    e = ev.normalizar({"fecha": "2026-12-01T10:00:00", "log": "algo-raro"}, plataforma="linux")
    assert e["plataforma"] == "linux"


def test_log_desconocido_sin_plataforma_falla():
    with pytest.raises(ev.EventoInvalido, match="plataforma"):
        ev.normalizar({"fecha": "2026-12-01T10:00:00", "log": "algo-raro"})


# --- Validación ------------------------------------------------------------

@pytest.mark.parametrize("evento, mensaje", [
    ({"log": "System"}, "fecha"),
    ({"fecha": "2026-12-01T10:00:00"}, "log"),
    ({"fecha": "ayer", "log": "System"}, "fecha no válida"),
    ({"fecha": 12345, "log": "System"}, "fecha no válida"),
    ({"fecha": "2026-12-01T10:00:00", "log": "System", "nivel": "grave"}, "nivel"),
    ({"fecha": "2026-12-01T10:00:00", "log": "System", "event_id": "x"}, "event_id"),
    ({"fecha": "2026-12-01T10:00:00", "log": "auth", "nivel": "auditoria_fallo"}, "solo existe en Windows"),
])
def test_eventos_invalidos(evento, mensaje):
    with pytest.raises(ev.EventoInvalido, match=mensaje):
        ev.normalizar(evento)


def test_no_es_diccionario():
    with pytest.raises(ev.EventoInvalido):
        ev.normalizar(["fecha", "log"])


def test_valores_por_omision():
    e = ev.normalizar({"fecha": "2026-12-01T10:00:00.987654", "log": "System"})
    assert e["fecha"] == datetime(2026, 12, 1, 10, 0, 0)        # sin microsegundos
    assert (e["nivel"], e["event_id"], e["equipo"], e["mensaje"]) == ("info", 0, "", "")


def test_fecha_con_zona_se_pasa_a_hora_local():
    con_zona = datetime(2026, 12, 1, 16, 0, tzinfo=timezone.utc)
    e = ev.normalizar({"fecha": con_zona.isoformat(), "log": "journal"})
    assert e["fecha"].tzinfo is None
    assert e["fecha"] == con_zona.astimezone().replace(tzinfo=None)


# --- JSON ------------------------------------------------------------------

def test_a_json_deja_fuera_los_datos_crudos():
    salida = ev.a_json(ev.desde_awela(_awela()))
    assert "datos" not in salida and "campos" not in salida
    assert salida["fecha"] == "2026-11-30T23:18:49"
    json.dumps(salida)                                     # serializable


def test_ida_y_vuelta_por_json():
    original = ev.desde_awela(_awela())
    texto = json.dumps([ev.a_json(original, incluir_crudos=True)])
    assert ev.desde_json(json.loads(texto)) == [original]


def test_desde_json_ordena_del_mas_reciente():
    base = datetime(2026, 12, 1)
    lista = [{"fecha": (base + timedelta(hours=h)).isoformat(), "log": "System"} for h in (1, 3, 2)]
    assert [e["fecha"].hour for e in ev.desde_json(lista)] == [3, 2, 1]


def test_desde_json_rechaza_lo_que_no_es_lista():
    with pytest.raises(ev.EventoInvalido, match="lista"):
        ev.desde_json({"fecha": "2026-12-01T10:00:00", "log": "System"})


# --- Equivalencia con los cargadores de AWELA y AWELO -----------------------

def test_ejemplo_de_windows_igual_que_awela():
    """Cada evento de ejemplo convertido conserva los valores que da el cargador de AWELA.

    Con el ejemplo que vio AWELA (la copia congelada): el de datos/ ya trae eventos de
    Defender, con `campos`, que AWELA no conoce.
    """
    lts = Path(__file__).resolve().parents[1] / "equivalencia" / "ejemplo_windows_lts.json"
    crudos = json.loads(lts.read_text(encoding="utf-8-sig"))
    unicos = ev.desde_json(crudos, plataforma="windows")
    de_awela = cargar_windows(lts)
    assert len(unicos) == len(de_awela) == len(crudos)
    for u, a in zip(unicos, de_awela):
        assert {k: u[k] for k in a} == a
        assert u["plataforma"] == "windows" and u["campos"] == {}


def test_los_eventos_de_defender_conservan_sus_campos_por_nombre():
    """Los dos cargadores dejan `campos` (los canales modernos); las reglas los usan."""
    crudos = json.loads(EJEMPLO_WINDOWS.read_text(encoding="utf-8-sig"))
    de_defender = [e for e in crudos if e["log"] == "Defender" and e.get("campos")]
    assert de_defender
    for cargados in (ev.desde_json(de_defender, plataforma="windows"),
                     [e for e in cargar_windows(EJEMPLO_WINDOWS) if e.get("campos")]):
        assert {e["campos"]["Threat Name"] for e in cargados} == {"Trojan:Win32/Ejemplo.A",
                                                                   "PUA:Win32/Ejemplo.B"}


def test_ejemplo_de_linux_igual_que_awelo():
    crudos = json.loads(EJEMPLO_LINUX.read_text(encoding="utf-8-sig"))
    unicos = ev.desde_json(crudos)                       # traen "plataforma": "linux"
    de_awelo = cargar_linux(EJEMPLO_LINUX)
    assert unicos == de_awelo
    assert {e["plataforma"] for e in unicos} == {"linux"}


def test_los_dos_ejemplos_juntos_en_una_sola_lista():
    """El objetivo de la fase 1: eventos de las dos plataformas en un mismo formato."""
    crudos = (json.loads(EJEMPLO_WINDOWS.read_text(encoding="utf-8-sig"))
              + json.loads(EJEMPLO_LINUX.read_text(encoding="utf-8-sig")))
    eventos = ev.desde_json(crudos)                      # Windows por el log; Linux por la llave
    assert {e["plataforma"] for e in eventos} == {"windows", "linux"}
    assert all(tuple(e) == ev.CAMPOS for e in eventos)
    assert all(a["fecha"] >= b["fecha"] for a, b in zip(eventos, eventos[1:]))
