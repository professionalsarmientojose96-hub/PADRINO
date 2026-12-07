"""Tests del reporte HTML, de los eventos de ejemplo y del camino completo desde auth.log."""

import os
import re
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from tests.linux.conftest import RAIZ, evento
from padrino.linux import cli as main
from padrino.linux.archivo import cargar_eventos
from padrino.linux.arranques import apagados_inesperados
from padrino.linux.lectores import archivos
from padrino.linux.reglas import evaluar
from padrino.linux.reglas.salud import REGLAS_SALUD
from padrino.linux.reglas.seguridad import REGLAS_SEGURIDAD
from padrino.linux.reporte import generar_html

EJEMPLO = RAIZ / "datos" / "linux" / "eventos_ejemplo.json"
T0 = datetime(2026, 12, 1, 3, 0)


@pytest.fixture(scope="module")
def ejemplo():
    return cargar_eventos(EJEMPLO)


# --- Eventos de ejemplo -----------------------------------------------------

def test_ejemplo_cubre_todas_las_reglas(ejemplo):
    salud = {h.regla.clave for h in evaluar(ejemplo + apagados_inesperados(ejemplo), REGLAS_SALUD)}
    seguridad = {h.regla.clave for h in evaluar(ejemplo, REGLAS_SEGURIDAD)}
    assert salud == {r.clave for r in REGLAS_SALUD}
    assert seguridad == {r.clave for r in REGLAS_SEGURIDAD}


def test_ejemplo_solo_usa_ips_de_documentacion(ejemplo):
    import re
    ips = {ip for e in ejemplo for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", e["mensaje"])}
    assert ips and all(ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")) for ip in ips)


def test_ejemplo_es_reproducible(tmp_path, monkeypatch):
    """El generador con semilla fija produce exactamente el archivo del repo."""
    import runpy
    salida = tmp_path / "eventos_ejemplo.json"
    monkeypatch.setattr(Path, "with_name", lambda self, nombre: salida)
    runpy.run_path(str(RAIZ / "datos" / "linux" / "generar_ejemplo.py"), run_name="__main__")
    assert salida.read_text(encoding="utf-8") == EJEMPLO.read_text(encoding="utf-8")


# --- Reporte ----------------------------------------------------------------

def _reporte(eventos, **opciones):
    salud = evaluar(eventos + apagados_inesperados(eventos), REGLAS_SALUD)
    seguridad = evaluar(eventos, REGLAS_SEGURIDAD)
    return generar_html(eventos, salud, seguridad, logs_revisados=["journald"], **opciones)


def _visible(pagina):
    """La página sin <style> ni <script> (el CSS y el JS sirven a las dos plataformas)."""
    return re.sub(r"(?s)<(style|script)\b.*?</\1>", "", pagina)


def test_reporte_de_ejemplo_tiene_identidad_de_padrino_y_datos_de_linux(ejemplo):
    pagina = _reporte(ejemplo, anonimizar=False)
    visible = _visible(pagina)
    assert "<title>PADRINO · Reporte de servidor-demo</title>" in pagina
    assert "Platform Audit, Detection &amp; Response" in visible
    assert "Reporte de salud y seguridad · Linux" in visible
    assert '<span class="plataforma linux">Linux</span>' in visible
    # Nada de Windows en lo visible: ni chips, ni logs, ni niveles de auditoría
    assert 'class="plataforma windows"' not in visible
    assert "Security" not in visible and "auditoría" not in visible
    assert "Eventos críticos, errores y advertencias por día" in visible
    assert "Requiere atención" in visible and "El padrino está preocupado." in visible
    assert "40 intentos desde 203.0.113.45" in pagina      # ráfaga con su IP de origen
    assert "Apagado inesperado" in pagina


def test_reporte_anonimizado_oculta_ips_de_rafagas_y_equipo(ejemplo):
    pagina = _reporte(ejemplo)
    assert "203.0.113.45" not in pagina and "servidor-demo" not in pagina
    assert "intentos desde IP_" in pagina


def test_reporte_escapa_texto_de_los_eventos():
    malicioso = "Failed password for <script>alert(1)</script> from 203.0.113.9 port 22 ssh2"
    eventos = [evento("sshd", malicioso, fecha=T0 + timedelta(minutes=m)) for m in range(6)]
    pagina = _reporte(eventos, anonimizar=False)
    assert "<script>alert(1)</script>" not in pagina
    assert "&lt;script&gt;" in pagina


def test_reporte_sin_permisos_lo_avisa():
    pagina = _reporte([evento("kernel", "x", nivel="error", fecha=T0)], seguridad_revisada=False)
    assert "Sin permisos para leer toda la autenticación" in pagina
    assert "sin permisos para la autenticación" in pagina


def test_comando_reporte(tmp_path, capsys):
    salida = tmp_path / "reporte.html"
    assert main.main(["reporte", "--desde-archivo", str(EJEMPLO), "--salida", str(salida)]) == 0
    assert "Reporte (anonimizado)" in capsys.readouterr().out
    assert "<title>PADRINO · Reporte de" in salida.read_text(encoding="utf-8")


# --- Camino completo desde un auth.log (lo mismo que prueba la CI en Debian/Fedora) ---

@pytest.mark.parametrize("nombre", ["auth.log", "secure"])
def test_fuerza_bruta_desde_archivo_de_log(tmp_path, nombre):
    ahora = datetime.now().replace(microsecond=0)
    lineas = [f"{(ahora - timedelta(minutes=6 - i)):%b %e %H:%M:%S} servidor-ci sshd[100{i}]: "
              f"Failed password for invalid user prueba{i} from 203.0.113.7 port 4000{i} ssh2\n"
              for i in range(6)]
    ruta = tmp_path / "var" / "log" / nombre
    ruta.parent.mkdir(parents=True)
    ruta.write_text("".join(lineas), encoding="utf-8")
    os.utime(ruta, (ahora.timestamp(), ahora.timestamp()))

    eventos = archivos.leer_eventos("auth", desde=ahora - timedelta(days=1), raiz=tmp_path)
    [h] = evaluar(eventos, REGLAS_SEGURIDAD)
    assert h.gravedad == "alta" and h.rafagas_por_grupo[0][0] == "203.0.113.7"
    assert h.rafagas_por_grupo[0][3] == 6
