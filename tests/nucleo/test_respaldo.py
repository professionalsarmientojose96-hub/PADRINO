"""Respaldos (R.8): la carpeta de --respaldo y las fallas de Copias de seguridad de Windows Server."""

import os
from argparse import Namespace
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from padrino.nucleo import postura as p
from padrino.nucleo.reglas import evaluar
from padrino.windows.reglas.salud import REGLAS_SALUD

AHORA = datetime(2026, 12, 14, 9, 0)


def _hace(**edad):
    return (AHORA - timedelta(**edad)).timestamp()


def _revisar(*fechas, ruta="R:\\respaldos"):
    return p.revisar_respaldo(ruta, "windows", AHORA, recorrer=lambda _ruta: iter(fechas))


def _falla(error):
    def recorrer(_ruta):
        raise error
        yield  # noqa: unreachable: es un generador

    return lambda: p.revisar_respaldo("R:\\respaldos", "windows", AHORA, recorrer=recorrer)


# --- La carpeta de respaldos ----------------------------------------------------

def test_sin_carpeta_no_se_da_por_bueno():
    r = p.revisar_respaldo(None, "windows", AHORA)
    assert r["estado"] == "sin_revisar" and "--respaldo RUTA" in r["detalle"]


def test_reciente_esta_bien_y_dice_de_cuando():
    r = _revisar(_hace(days=20), _hace(hours=1), _hace(days=2))
    assert r["estado"] == "bien"
    assert r["detalle"] == "el archivo más reciente es del 2026-12-14 08:00 (hace 1 hora), de 3 archivos"


@pytest.mark.parametrize("edad, estado, gravedad", [
    (timedelta(days=3), "bien", None),                         # un fin de semana sin respaldo
    (timedelta(days=3, minutes=1), "riesgo", "media"),
    (timedelta(days=7), "riesgo", "media"),
    (timedelta(days=7, minutes=1), "riesgo", "alta"),
    (timedelta(days=45), "riesgo", "alta"),
])
def test_los_cortes_de_dias(edad, estado, gravedad):
    r = _revisar((AHORA - edad).timestamp())
    assert (r["estado"], r["gravedad"]) == (estado, gravedad)


def test_la_edad_se_dice_en_horas_y_luego_en_dias():
    assert "(hace menos de 1 hora)" in _revisar(_hace(minutes=59))["detalle"]
    assert "(hace 47 horas)" in _revisar(_hace(hours=47, minutes=59))["detalle"]
    assert "(hace 2 días)" in _revisar(_hace(hours=48))["detalle"]
    assert "(hace 10 días)" in _revisar(_hace(days=10, hours=5))["detalle"]


def test_carpeta_vacia_es_riesgo():
    r = _revisar()
    assert (r["estado"], r["gravedad"], r["detalle"]) == ("riesgo", "alta", "la carpeta de respaldos está vacía")


@pytest.mark.parametrize("error", [FileNotFoundError(2, "x"), NotADirectoryError(20, "x")])
def test_carpeta_que_no_esta_es_riesgo(error):
    r = _falla(error)()
    assert (r["estado"], r["gravedad"]) == ("riesgo", "alta") and "¿está conectado" in r["detalle"]


def test_sin_permiso_o_error_de_red_queda_sin_revisar():
    assert _falla(PermissionError(13, "Acceso denegado"))()["estado"] == "sin_revisar"
    r = _falla(OSError(53, "No se encontró la ruta de acceso de la red"))()
    assert r["estado"] == "sin_revisar" and "No se encontró la ruta de acceso de la red" in r["detalle"]


def test_las_fechas_en_el_futuro_no_cuentan():
    futuro = (AHORA + timedelta(days=30)).timestamp()
    r = _revisar(futuro, _hace(days=10))
    assert r["estado"] == "riesgo" and "1 con fecha en el futuro" in r["detalle"]
    assert _revisar((AHORA + timedelta(hours=20)).timestamp())["estado"] == "bien"   # reloj adelantado poco
    assert _revisar(futuro)["estado"] == "sin_revisar"


def test_con_demasiados_archivos_solo_un_respaldo_reciente_es_prueba(monkeypatch):
    monkeypatch.setattr(p, "RESPALDO_MAX_ARCHIVOS", 3)
    viejo = _revisar(_hace(days=9), _hace(days=9), _hace(days=9), _hace(hours=1))   # el nuevo no se vio
    assert viejo["estado"] == "sin_revisar" and "indica la subcarpeta" in viejo["detalle"]
    assert "de 3 archivos revisados" in viejo["detalle"]
    assert _revisar(_hace(hours=1), _hace(days=9), _hace(days=9), _hace(days=9))["estado"] == "bien"
    assert _revisar(_hace(days=9), _hace(days=9))["estado"] == "riesgo"                # cabe completo


def test_el_detalle_no_lleva_la_ruta():
    for r in (_revisar(_hace(hours=1), ruta=r"\\NAS-OFICINA\respaldos\ana"), _revisar(ruta=r"\\NAS-OFICINA\x")):
        assert "NAS" not in r["detalle"] and "ana" not in r["detalle"]


def test_la_fecha_de_un_archivo_es_la_mas_nueva_entre_modificacion_y_creacion():
    assert p.fecha_de_archivo(SimpleNamespace(st_mtime=1, st_ctime=5)) == 5
    assert p.fecha_de_archivo(SimpleNamespace(st_mtime=9, st_ctime=5)) == 9
    assert p.fecha_de_archivo(SimpleNamespace(st_mtime=1, st_ctime=2, st_birthtime=7)) == 7


def test_recorre_subcarpetas_de_verdad(tmp_path):
    (tmp_path / "2026-12" / "lunes").mkdir(parents=True)
    for nombre in ("a.bak", "2026-12/b.bak", "2026-12/lunes/c.bak"):
        (tmp_path / nombre).write_text("x")
    assert len(list(p.recorrer_respaldo(str(tmp_path)))) == 3
    with pytest.raises(FileNotFoundError):
        list(p.recorrer_respaldo(str(tmp_path / "no_existe")))
    with pytest.raises(NotADirectoryError):
        list(p.recorrer_respaldo(str(tmp_path / "a.bak")))


def test_una_copia_que_conserva_la_fecha_original_cuenta_como_nueva(tmp_path):
    """Muchos programas copian conservando la fecha de modificación: llegó hoy, aunque diga 2024."""
    archivo = tmp_path / "contabilidad.bak"
    archivo.write_text("x")
    viejo = datetime(2024, 1, 1).timestamp()
    os.utime(archivo, (viejo, viejo))
    r = p.revisar_respaldo(str(tmp_path), "windows")
    assert r["estado"] == "bien" and r["detalle"].endswith("de 1 archivo")


# --- En la postura ---------------------------------------------------------------

def _postura():
    return p.armar({}, [p.revision("uac", "bien", "encendido"),
                        p.revision("firewall", "riesgo", "apagado", gravedad="media"),
                        p.revision("respaldo", "bien", "viejo")])


def test_con_respaldo_reemplaza_y_ordena(tmp_path):
    postura = p.con_respaldo(_postura(), Namespace(respaldo=str(tmp_path / "no_existe")), "linux")
    assert [(r["clave"], r["estado"]) for r in postura["revisiones"]] == [
        ("respaldo", "riesgo"), ("firewall", "riesgo"), ("uac", "bien")]
    assert p.validar(postura)
    sin = p.con_respaldo(_postura(), Namespace(), "windows")
    assert [r["estado"] for r in sin["revisiones"] if r["clave"] == "respaldo"] == ["sin_revisar"]


def test_comando_y_analisis_llevan_el_respaldo(tmp_path, capsys):
    (tmp_path / "hoy.bak").write_text("x")
    args = Namespace(respaldo=str(tmp_path), postura=True, salida=None)
    assert p.comando(args, _postura, "windows") == 0
    assert "[ ok  ] Respaldo reciente: el archivo más reciente es del" in capsys.readouterr().out
    analisis = p.para_analisis(args, _postura, "linux")
    [r] = [r for r in analisis["revisiones"] if r["clave"] == "respaldo"]
    assert r["estado"] == "bien" and r["detalle"].startswith("el archivo más reciente es del")


@pytest.mark.parametrize("plataforma", ["windows", "linux"])
def test_los_dos_cli_tienen_la_opcion(plataforma):
    from importlib import import_module

    cli = import_module(f"padrino.{plataforma}.cli")
    assert cli.crear_parser().parse_args(["postura", "--respaldo", "/mnt/nas"]).respaldo == "/mnt/nas"


# --- Copias de seguridad de Windows Server ----------------------------------------
# Event IDs del manifiesto del proveedor (Get-WinEvent -ListProvider Microsoft-Windows-Backup),
# los que escribe en Application

ESPERADAS = {
    "respaldo_fallido": {517, 518, 521, 526, 527, 528, 544, 545, 546, 561, 564},
    "respaldo_danado": {514},
    "respaldo_con_errores": {519, 525, 547, 565, 658},
    "respaldo_desactivado": {610, 612},
}


def _backup(event_id, fuente="Microsoft-Windows-Backup", log="Application"):
    return {"fecha": AHORA, "log": log, "fuente": fuente, "event_id": event_id, "nivel": "error",
            "mensaje": "", "datos": [], "plataforma": "windows"}


@pytest.mark.parametrize("clave, event_id", [(c, i) for c, ids in ESPERADAS.items() for i in sorted(ids)])
def test_cada_event_id_cae_en_su_regla(clave, event_id):
    assert [h.regla.clave for h in evaluar([_backup(event_id)], REGLAS_SALUD)] == [clave]


def test_las_reglas_tienen_exactamente_esos_ids():
    reglas = {r.clave: set(r.ids) for r in REGLAS_SALUD if r.clave in ESPERADAS}
    assert reglas == ESPERADAS


@pytest.mark.parametrize("evento", [
    _backup(4),                                        # terminó bien (canal propio)
    _backup(608),                                      # se configuró la copia programada
    _backup(517, fuente="Otra-App"),                   # mismo ID, otro programa
    _backup(5, log="Microsoft-Windows-Backup"),        # canal propio: no se lee (no contar doble)
    _backup(517, log="Microsoft-Windows-Backup"),
])
def test_no_cuenta_lo_que_no_es_una_falla_en_application(evento):
    assert not [h for h in evaluar([evento], REGLAS_SALUD) if h.regla.clave in ESPERADAS]
