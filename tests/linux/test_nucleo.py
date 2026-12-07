"""Tests del núcleo tomado de AWELA: motor de reglas, filtros, archivo, exportación y reporte.

Confirman que el trasplante funciona antes de agregar lo propio de Linux.
"""

import json
from datetime import datetime, timedelta

import pytest

from tests.linux.conftest import evento
from padrino.linux.archivo import FuenteArchivo, cargar_eventos
from padrino.linux.exportar import COLUMNAS, exportar
from padrino.linux.filtros import filtrar
from padrino.linux.reglas import Regla, dato, evaluar, rafagas
from padrino.linux.reporte import generar_html

T0 = datetime(2026, 12, 1, 3, 0)

REGLA_ALTA = Regla(clave="prueba_alta", titulo="Prueba alta", ids=frozenset({1}),
                   fuentes=frozenset({"kernel"}), gravedad="alta", explicacion="x",
                   recomendacion="y", logs=frozenset({"journal"}))
REGLA_UMBRAL = Regla(clave="prueba_umbral", titulo="Prueba umbral", ids=frozenset({2}),
                     fuentes=frozenset({"sshd"}), gravedad="baja", explicacion="x",
                     recomendacion="y", logs=frozenset({"journal"}),
                     obtener_objeto=lambda e: dato(e, 0), umbral=(5, 10), gravedad_umbral="alta")


def test_motor_compara_id_fuente_y_log():
    assert evaluar([evento("kernel", event_id=1)], [REGLA_ALTA])
    assert not evaluar([evento("otro", event_id=1)], [REGLA_ALTA])
    assert not evaluar([evento("kernel", event_id=1, log="otro")], [REGLA_ALTA])


def test_umbral_sube_gravedad_y_agrupa_objetos():
    eventos = [evento("sshd", event_id=2, datos=["203.0.113.5"], fecha=T0 + timedelta(minutes=m))
               for m in range(5)]
    [h] = evaluar(eventos, [REGLA_UMBRAL])
    assert h.gravedad == "alta" and h.por_objeto == {"203.0.113.5": 5}
    [h4] = evaluar(eventos[:4], [REGLA_UMBRAL])
    assert h4.gravedad == "baja"


def test_rafagas():
    fechas = [T0 + timedelta(minutes=m) for m in (0, 1, 2, 60, 61, 62)]
    assert len(rafagas(fechas, 3, 5)) == 2


def test_filtrar():
    a = evento("x", nivel="error", fecha=datetime(2026, 1, 1))
    b = evento("x", nivel="info", fecha=datetime(2026, 12, 1))
    assert filtrar([a, b], niveles=["error"]) == [a]
    assert filtrar([a, b], desde=datetime(2026, 6, 1)) == [b]


def test_archivo_y_exportacion(tmp_path):
    original = [evento("sshd", mensaje="hola", datos=["secreto"], fecha=T0)]
    ruta = exportar(original, "json", carpeta=tmp_path)
    assert set(json.loads(ruta.read_text(encoding="utf-8"))[0]) == set(COLUMNAS)
    assert "secreto" not in ruta.read_text(encoding="utf-8")

    cargados = cargar_eventos(ruta)
    assert cargados[0]["fecha"] == T0 and cargados[0]["fuente"] == "sshd"
    fuente = FuenteArchivo(ruta)
    assert fuente.leer_eventos("journal") and fuente.ultima_fecha == T0


def test_archivo_rechaza_lo_que_no_es_lista(tmp_path):
    ruta = tmp_path / "malo.json"
    ruta.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError):
        cargar_eventos(ruta)


def test_reporte_escapa_html_y_no_deja_huecos():
    e = evento("sshd", event_id=2, datos=["<script>x</script>"], fecha=T0)
    pagina = generar_html([e], [], evaluar([e], [REGLA_UMBRAL]), anonimizar=False)
    assert "{{" not in pagina
    assert "<script>x</script>" not in pagina and "&lt;script&gt;" in pagina
