"""Demo para GitHub Pages (demo/generar.py): portada, un reporte por plataforma y la vitrina de Pro."""

import importlib.util
import ipaddress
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
    assert sorted(paginas) == ["flota.html", "index.html", "linux.html", "windows.html"]


def test_los_enlaces_de_la_portada_existen(sitio):
    _, _, paginas = sitio
    enlaces = re.findall(r'href="([^"#:]+)"', paginas["index.html"])
    assert sorted(enlaces) == ["flota.html", "linux.html", "windows.html"]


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


# --- Vitrina de PADRINO Pro (tarea 2.6): HTML generado en Pro y subido ya hecho ---------

DOCUMENTACION = [ipaddress.ip_network(r) for r in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def test_la_vitrina_se_publica_tal_cual(sitio):
    destino, _, _ = sitio
    assert (destino / "flota.html").read_bytes() == (RAIZ / "demo" / "flota.html").read_bytes()


def test_la_vitrina_es_sintetica(sitio):
    """Es la única página que no genera Core: se revisa que no traiga nada real."""
    _, _, paginas = sitio
    flota = paginas["flota.html"]
    assert "PADRINO Pro · Reporte de flota" in flota and "Datos sintéticos" in flota
    assert "reales" not in flota                       # sin el aviso de un reporte de empresa
    equipos = re.findall(r'<td class="nombre"><strong>([^<]+)</strong>', flota)
    assert len(equipos) == 6 and all(e.endswith(".example") for e in equipos)
    for ip in set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", flota)):
        assert any(ipaddress.ip_address(ip) in red for red in DOCUMENTACION), ip
    assert 'href="index.html"' in flota                # vuelve a la portada


def test_la_vitrina_no_anuncia_el_modulo_de_parches(sitio):
    """El módulo "qué parchear primero" no se menciona en público hasta validarlo."""
    _, _, paginas = sitio
    for nombre, pagina in paginas.items():
        assert not re.search(r"parche|vulnerab|\bKEV\b|\bEPSS\b|\bCVE", pagina, re.I), nombre


def test_la_tarjeta_de_pro_dice_lo_que_trae_la_vitrina(sitio):
    _, _, paginas = sitio
    assert "Flota de ejemplo · 6 equipos" in paginas["index.html"]
    assert "<span>Equipos</span>6 (3 Linux, 3 Windows)" in paginas["flota.html"]
