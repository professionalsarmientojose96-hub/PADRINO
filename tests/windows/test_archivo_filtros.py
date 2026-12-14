import json
from datetime import datetime, timedelta

import pytest

from tests.windows.conftest import EJEMPLO, evento
from padrino.windows.archivo import FuenteArchivo, cargar_eventos
from padrino.windows.exportar import COLUMNAS, exportar
from padrino.windows.filtros import fecha_desde_dias, filtrar


def test_cargar_eventos_convierte_fechas_y_ordena(eventos_ejemplo):
    assert len(eventos_ejemplo) > 1000
    assert all(isinstance(e["fecha"], datetime) for e in eventos_ejemplo)
    fechas = [e["fecha"] for e in eventos_ejemplo]
    assert fechas == sorted(fechas, reverse=True)
    assert {e["log"] for e in eventos_ejemplo} == {"System", "Application", "Security", "Defender"}


def test_cargar_eventos_rechaza_algo_que_no_es_lista(tmp_path):
    ruta = tmp_path / "malo.json"
    ruta.write_text('{"no": "lista"}', encoding="utf-8")
    with pytest.raises(ValueError):
        cargar_eventos(ruta)


def test_fuente_archivo_filtra_por_log_fecha_y_maximo():
    fuente = FuenteArchivo(EJEMPLO)
    desde = fuente.desde_dias(7)
    assert desde == fuente.ultima_fecha - timedelta(days=7)

    system = fuente.leer_eventos("System", maximo=10**6, desde=desde)
    assert system and all(e["log"] == "System" and e["fecha"] >= desde for e in system)
    assert len(fuente.leer_eventos("System", maximo=5)) == 5
    assert fuente.desde_dias(0) is None
    assert fuente.es_administrador()


def test_filtrar_por_nivel_id_y_fecha():
    viejo = evento(41, "x", nivel="error", fecha=datetime(2026, 1, 1))
    nuevo = evento(41, "x", nivel="error", fecha=datetime(2026, 12, 1))
    info = evento(7036, "x", nivel="info", fecha=datetime(2026, 12, 1))
    eventos = [viejo, nuevo, info]

    assert filtrar(eventos, niveles=["error"]) == [viejo, nuevo]
    assert filtrar(eventos, ids=[7036]) == [info]
    assert filtrar(eventos, desde=datetime(2026, 6, 1)) == [nuevo, info]
    assert filtrar(eventos) == eventos


def test_fecha_desde_dias():
    assert fecha_desde_dias(0) is None
    hace7 = fecha_desde_dias(7)
    assert abs((datetime.now() - hace7) - timedelta(days=7)) < timedelta(seconds=5)


def test_exportar_json_no_incluye_campos_crudos(tmp_path):
    e = evento(4625, "Microsoft-Windows-Security-Auditing", datos=["secreto"] * 21)
    ruta = exportar([e], "json", carpeta=tmp_path)
    datos = json.loads(ruta.read_text(encoding="utf-8"))
    assert set(datos[0]) == set(COLUMNAS)
    assert "secreto" not in ruta.read_text(encoding="utf-8")


def test_exportar_csv_con_bom_para_excel(tmp_path):
    ruta = exportar([evento(41, "Kernel-Power", mensaje="Apagado inesperado")], "csv", carpeta=tmp_path)
    assert ruta.read_bytes().startswith(b"\xef\xbb\xbf")
