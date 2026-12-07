"""Comando `padrino`: detecta la plataforma y delega en el CLI de Windows o de Linux."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from padrino import __version__
from padrino import main as padrino

RAIZ = Path(__file__).resolve().parents[1]
EJEMPLO_WINDOWS = RAIZ / "datos" / "windows" / "eventos_ejemplo.json"
EJEMPLO_LINUX = RAIZ / "datos" / "linux" / "eventos_ejemplo.json"


@pytest.fixture
def llamadas(monkeypatch):
    """Reemplaza los dos CLI por uno que anota con qué argumentos se llamó."""
    from padrino.linux import cli as cli_linux
    from padrino.windows import cli as cli_windows
    anotadas = []
    monkeypatch.setattr(cli_windows, "main", lambda argv: anotadas.append(("windows", argv)) or 0)
    monkeypatch.setattr(cli_linux, "main", lambda argv: anotadas.append(("linux", argv)) or 0)
    return anotadas


# --- Detección de plataforma ------------------------------------------------

@pytest.mark.parametrize("sistema, esperada", [("win32", "windows"), ("linux", "linux")])
def test_detecta_el_sistema(llamadas, sistema, esperada):
    assert padrino.main(["salud", "--dias", "7"], sistema=sistema) == 0
    assert llamadas == [(esperada, ["salud", "--dias", "7"])]


def test_sistema_desconocido_sin_archivo(llamadas, capsys):
    assert padrino.main(["salud"], sistema="darwin") == 1
    assert llamadas == []
    assert "no es Windows ni Linux" in capsys.readouterr().out


@pytest.mark.parametrize("archivo, esperada", [(EJEMPLO_WINDOWS, "windows"), (EJEMPLO_LINUX, "linux")])
def test_con_archivo_gana_la_plataforma_de_los_eventos(llamadas, archivo, esperada):
    """La demo de Linux se ve en Windows y al revés."""
    otro = "linux" if esperada == "windows" else "win32"
    assert padrino.main(["reporte", "--desde-archivo", str(archivo)], sistema=otro) == 0
    assert llamadas[0][0] == esperada


@pytest.mark.parametrize("argv", [
    ["--plataforma", "linux", "salud"],
    ["salud", "--plataforma=linux"],
])
def test_plataforma_explicita_gana_y_no_se_pasa_al_cli(llamadas, argv):
    assert padrino.main(argv, sistema="win32") == 0
    assert llamadas == [("linux", ["salud"])]


def test_plataforma_invalida(llamadas, capsys):
    assert padrino.main(["--plataforma", "macos"], sistema="linux") == 1
    assert llamadas == [] and "plataforma desconocida" in capsys.readouterr().out


def test_archivo_mezclado_pide_la_plataforma(tmp_path, llamadas, capsys):
    mezclado = tmp_path / "mezclado.json"
    mezclado.write_text(json.dumps([
        {"fecha": "2026-12-01T10:00:00", "log": "System", "event_id": 41},
        {"fecha": "2026-12-01T10:00:00", "log": "journal", "plataforma": "linux", "event_id": 0},
    ]), encoding="utf-8")
    assert padrino.main(["--desde-archivo", str(mezclado)], sistema="linux") == 1
    assert "trae eventos de Windows y de Linux" in capsys.readouterr().out
    assert padrino.main(["--desde-archivo", str(mezclado), "--plataforma", "windows"], sistema="linux") == 0
    assert llamadas[0][0] == "windows"


def test_archivo_que_no_existe(llamadas, capsys):
    assert padrino.main(["--desde-archivo", "no_existe.json"], sistema="linux") == 1
    assert "no se pudo leer no_existe.json" in capsys.readouterr().out


# --- Ayuda y versión --------------------------------------------------------

def test_version(capsys):
    assert padrino.main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == f"padrino {__version__}"


@pytest.mark.parametrize("plataforma, opcion", [("windows", "--servidor"), ("linux", "--unidad")])
def test_ayuda_muestra_padrino_y_las_opciones_de_la_plataforma(capsys, plataforma, opcion):
    assert padrino.main(["--plataforma", plataforma, "--help"]) == 0
    salida = capsys.readouterr().out
    assert "PADRINO" in salida and "usage: padrino" in salida and opcion in salida


def test_opcion_de_la_otra_plataforma_es_error(capsys):
    """--unidad es de Linux: en Windows argparse la rechaza y padrino regresa 2, sin excepción."""
    assert padrino.main(["--plataforma", "windows", "--unidad", "ssh"]) == 2


# --- De punta a punta, con los ejemplos sintéticos ---------------------------

@pytest.mark.parametrize("archivo, titulo", [(EJEMPLO_WINDOWS, "Windows"), (EJEMPLO_LINUX, "Linux")])
def test_reporte_de_punta_a_punta(tmp_path, capsys, archivo, titulo):
    salida = tmp_path / "reporte.html"
    assert padrino.main(["reporte", "--desde-archivo", str(archivo), "--salida", str(salida)]) == 0
    pagina = salida.read_text(encoding="utf-8")
    assert f"Reporte de salud y seguridad · {titulo}" in pagina
    assert "PADRINO · Generando reporte" in capsys.readouterr().out


def test_python_m_padrino():
    """`python -m padrino` funciona como el comando (en otro proceso, como lo usaría alguien)."""
    resultado = subprocess.run([sys.executable, "-m", "padrino", "--version"], cwd=RAIZ,
                               capture_output=True, text=True, timeout=60)
    assert resultado.returncode == 0 and resultado.stdout.strip() == f"padrino {__version__}"


@pytest.mark.parametrize("archivo, plataforma, equipo", [
    (EJEMPLO_WINDOWS, "windows", "EQUIPO-DEMO"), (EJEMPLO_LINUX, "linux", "servidor-demo")])
def test_analizar_de_punta_a_punta(tmp_path, capsys, archivo, plataforma, equipo):
    from padrino.nucleo.analisis import cargar
    salida = tmp_path / "equipo.json"
    assert padrino.main(["analizar", "--desde-archivo", str(archivo), "--salida", str(salida)]) == 0
    analisis = cargar(salida)
    assert (analisis["plataforma"], analisis["equipo"], analisis["anonimizado"]) == (plataforma, equipo, False)
    assert analisis["padrino"] == __version__ and analisis["resumen"]["estado"] == "rojo"
    salida_texto = capsys.readouterr().out
    assert f"Análisis de {equipo}" in salida_texto and "los eventos no salen del equipo" in salida_texto


def test_analizar_anonimizado(tmp_path):
    from padrino.nucleo.analisis import cargar
    salida = tmp_path / "anon.json"
    assert padrino.main(["analizar", "--desde-archivo", str(EJEMPLO_LINUX), "--anonimizar",
                         "--salida", str(salida)]) == 0
    analisis = cargar(salida)
    assert analisis["anonimizado"] is True and analisis["equipo"] == "EQUIPO_1"
    assert "203.0.113.45" not in salida.read_text(encoding="utf-8")


@pytest.mark.parametrize("plataforma", ["windows", "linux"])
def test_ayuda_de_analizar(capsys, plataforma):
    assert padrino.main(["--plataforma", plataforma, "--help"]) == 0
    salida = capsys.readouterr().out
    assert "analizar" in salida and "--anonimizar" in salida
