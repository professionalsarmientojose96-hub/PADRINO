"""Demo de un equipo para GitHub Pages (demo/generar.py): portada + un reporte por plataforma."""

import importlib.util
import re
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parents[1]


def _modulo():
    spec = importlib.util.spec_from_file_location("demo_generar", RAIZ / "demo" / "generar.py")
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


@pytest.fixture(scope="module")
def sitio(tmp_path_factory):
    destino = tmp_path_factory.mktemp("_site")
    resumenes = _modulo().generar(destino)
    paginas = {p.name: p.read_text(encoding="utf-8") for p in destino.iterdir()}
    return destino, resumenes, paginas


def test_genera_portada_y_un_reporte_por_plataforma(sitio):
    _, _, paginas = sitio
    assert sorted(paginas) == ["index.html", "linux.html", "windows.html"]


def test_los_enlaces_de_la_portada_existen(sitio):
    _, _, paginas = sitio
    enlaces = re.findall(r'href="([^"#:]+)"', paginas["index.html"])
    assert sorted(enlaces) == ["linux.html", "windows.html"]


@pytest.mark.parametrize("plataforma, equipo, titulo", [
    ("windows", "EQUIPO-DEMO", "Windows"), ("linux", "servidor-demo", "Linux")])
def test_cada_reporte_es_de_un_equipo_y_su_plataforma(sitio, plataforma, equipo, titulo):
    _, _, paginas = sitio
    pagina = paginas[f"{plataforma}.html"]
    assert f"Reporte de salud y seguridad · {titulo}" in pagina
    assert f"<span>Equipo</span>{equipo}" in pagina


def test_las_cifras_de_la_portada_salen_del_reporte(sitio):
    """La tarjeta no puede decir otra cosa que el reporte al que lleva."""
    _, resumenes, paginas = sitio
    for r in resumenes:
        pagina = paginas[f"{r['plataforma']}.html"]
        assert r["hallazgos"] == pagina.count('<article class="hallazgo ')
        assert r["altas"] == pagina.count('<article class="hallazgo alta')
        assert f"{r['eventos']:,}" in pagina
        assert f"<b>{r['eventos']:,}</b>" in paginas["index.html"]
    assert {r["estado"] for r in resumenes} == {"rojo"}   # los ejemplos traen hallazgos graves


def test_datos_sinteticos_sin_rutas_del_equipo(sitio):
    """Sin anonimizar porque los datos son inventados, pero nunca la ruta de quien la genera."""
    destino, _, paginas = sitio
    assert "sintéticos" in paginas["index.html"]
    for nombre, pagina in paginas.items():
        assert str(RAIZ) not in pagina and str(destino) not in pagina, nombre
        assert str(Path.home()) not in pagina, nombre
    assert "archivo datos/linux/eventos_ejemplo.json" in paginas["linux.html"]
