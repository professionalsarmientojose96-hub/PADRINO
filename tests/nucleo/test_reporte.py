"""Reporte común: identidad de PADRINO y la plataforma visible en cada hallazgo."""

import json
import re
from pathlib import Path

import pytest

from padrino import __version__
from padrino.linux.archivo import cargar_eventos as cargar_linux
from padrino.linux.arranques import apagados_inesperados
from padrino.linux.reglas.salud import REGLAS_SALUD as SALUD_LINUX
from padrino.linux.reglas.seguridad import REGLAS_SEGURIDAD as SEGURIDAD_LINUX
from padrino.nucleo import reporte
from padrino.nucleo.reglas import evaluar
from padrino.windows.archivo import cargar_eventos as cargar_windows
from padrino.windows.reglas.salud import REGLAS_SALUD as SALUD_WINDOWS
from padrino.windows.reglas.seguridad import REGLAS_SEGURIDAD as SEGURIDAD_WINDOWS

DATOS = Path(__file__).resolve().parents[2] / "datos"


@pytest.fixture(scope="module")
def mezclados():
    """Los dos ejemplos juntos, como si fueran un solo reporte."""
    return (cargar_windows(DATOS / "windows" / "eventos_ejemplo.json")
            + cargar_linux(DATOS / "linux" / "eventos_ejemplo.json"))


def _generar(eventos, **opciones):
    salud = evaluar(eventos + apagados_inesperados(eventos), SALUD_WINDOWS + SALUD_LINUX)
    seguridad = evaluar(eventos, SEGURIDAD_WINDOWS + SEGURIDAD_LINUX)
    return reporte.generar_html(eventos, salud, seguridad, **opciones)


def _datos(pagina):
    return json.loads(re.search(r'<script id="datos-reporte" type="application/json">(.*?)</script>',
                                pagina, re.S).group(1))


def _articulos(pagina):
    return re.findall(r'<article class="hallazgo.*?</article>', pagina, re.S)


def test_identidad_de_padrino(mezclados):
    pagina = _generar(mezclados, anonimizar=False)
    assert "{{" not in pagina
    assert f'<meta name="generator" content="PADRINO {__version__}">' in pagina
    assert "🎩" in pagina and "El padrino está preocupado." in pagina
    assert "--acento: #a21caf;" in pagina
    assert "Reporte de salud y seguridad · Windows y Linux" in pagina


def test_cada_hallazgo_muestra_su_plataforma(mezclados):
    articulos = _articulos(_generar(mezclados, anonimizar=False))
    # 21 + 8 (0.3) de Windows; 23 de Linux + apagado_inesperado, que sale de los arranques
    assert len(articulos) == 21 + 8 + 4 + 24
    chips = [re.findall(r'class="plataforma (\w+)"', a) for a in articulos]
    assert all(len(c) == 1 for c in chips)                   # una sola plataforma por hallazgo
    assert sum(c == ["windows"] for c in chips) == 21 + 8 + 4
    assert sum(c == ["linux"] for c in chips) == 24


def test_ssh_y_rdp_son_hallazgos_separados(mezclados):
    articulos = _articulos(_generar(mezclados, anonimizar=False))
    fallidos = [a for a in articulos if "Inicios de sesión fallidos" in a
                or "Intentos fallidos de inicio de sesión por SSH" in a]
    assert sorted(re.search(r'class="plataforma (\w+)"', a).group(1) for a in fallidos) == ["linux", "windows"]


def test_niveles_segun_plataformas(mezclados):
    """Las series de la gráfica son las de las plataformas del reporte."""
    niveles = lambda p: [s["nivel"] for s in _datos(p)["series"]]
    windows = [e for e in mezclados if e.get("plataforma") != "linux"]
    linux = [e for e in mezclados if e.get("plataforma") == "linux"]
    assert niveles(_generar(windows)) == ["error", "advertencia", "auditoria_fallo"]
    assert niveles(_generar(linux)) == ["critico", "error", "advertencia"]
    assert niveles(_generar(mezclados)) == ["critico", "error", "advertencia", "auditoria_fallo"]
    assert "Eventos críticos, errores, advertencias y fallos de auditoría por día" in _generar(mezclados)


def test_series_suman_los_eventos_con_problema(mezclados):
    """Comprobación independiente de los números de la gráfica por día."""
    datos = _datos(_generar(mezclados))
    for serie in datos["series"]:
        esperado = sum(1 for e in mezclados if e["nivel"] == serie["nivel"])
        assert sum(serie["datos"]) == esperado, serie["nivel"]


def test_aviso_de_permisos_por_plataforma(mezclados):
    pagina = _generar(mezclados, seguridad_revisada=False)
    assert "No se pudo leer el log <strong>Security</strong> de Windows" in pagina
    assert "Sin permisos para leer toda la autenticación de Linux" in pagina
    assert "log Security no revisado (falta admin) · sin permisos para la autenticación" in pagina


def test_sin_eventos_ni_plataforma():
    pagina = reporte.generar_html([], [], [], seguridad_revisada=False)
    assert 'class="semaforo verde"' in pagina and "{{" not in pagina
    assert "No se pudieron leer los registros de seguridad" in pagina


def test_la_plataforma_explicita_gana(mezclados):
    linux = [e for e in mezclados if e.get("plataforma") == "linux"]
    pagina = reporte.generar_html(linux, [], [], plataformas=("windows",))
    assert [s["nivel"] for s in _datos(pagina)["series"]] == ["error", "advertencia", "auditoria_fallo"]


def test_mezclado_anonimizado_no_deja_ips_ni_equipos(mezclados):
    pagina = _generar(mezclados)
    for dato in ("203.0.113.45", "servidor-demo", "EQUIPO-DEMO"):
        assert dato not in pagina


def test_anonimizado_tampoco_deja_las_cuentas_de_los_objetos(mezclados, monkeypatch):
    """Antes se ocultaba la IP de "ana desde 203.0.113.45" pero no "ana" (venía así de las LTS)."""
    # El anonimizador oculta siempre al usuario actual: en los contenedores de la CI es root
    monkeypatch.setattr("getpass.getuser", lambda: "pepe")
    pagina = _generar(mezclados)
    objetos = re.findall(r"<li>([^<]+)<b>", pagina)
    assert any(o.startswith("USUARIO_") and " desde IP_" in o for o in objetos)
    for cuenta in ("ana", "luis", "soporte", "soporte2", "oracle", "invitado", "administrador"):
        assert not [o for o in objetos if o == cuenta or o.startswith(cuenta + " ")], cuenta
    assert "root desde IP_1" in objetos   # las cuentas del sistema se dejan ver, como en los mensajes
