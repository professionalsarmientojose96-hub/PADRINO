"""Inventario de software (tarea 2.7): núcleo, registro de Windows, dpkg / rpm y CLI."""

import csv
import json
import subprocess
from datetime import datetime

import pytest

from padrino import main as padrino
from padrino.linux import inventario as linux
from padrino.nucleo import inventario as nucleo
from padrino.nucleo.analisis import AnalisisInvalido, construir, validar
from padrino.windows import inventario as windows

# --- Núcleo -----------------------------------------------------------------------------

def test_programa_limpia_y_descarta_sin_nombre():
    assert nucleo.programa("  7-Zip\x00 24.08 ", " 24.08 ", None) == \
        {"nombre": "7-Zip 24.08", "version": "24.08", "editor": ""}
    assert nucleo.programa("   ") is None and nucleo.programa(None) is None
    assert nucleo.programa("App", 3, "Ed\n  Inc") == {"nombre": "App", "version": "3", "editor": "Ed Inc"}


def test_armar_quita_repetidos_y_ordena():
    p = nucleo.programa
    inv = nucleo.armar("registro", [p("zeta", "1"), p("Alfa", "2", "X"), None, p("alfa", "2", "x"), p("Alfa", "1")])
    assert [(x["nombre"], x["version"]) for x in inv["programas"]] == [("Alfa", "1"), ("Alfa", "2"), ("zeta", "1")]
    with pytest.raises(ValueError):
        nucleo.armar("apt", [])


@pytest.mark.parametrize("malo", [
    None, {"fuente": "otra", "programas": []}, {"fuente": "dpkg", "programas": {}},
    {"fuente": "dpkg", "programas": [{"nombre": "a", "version": "1"}]},
    {"fuente": "dpkg", "programas": [{"nombre": "", "version": "1", "editor": ""}]},
    {"fuente": "dpkg", "programas": [{"nombre": "a", "version": 1, "editor": ""}]},
    {"fuente": "dpkg", "programas": [{"nombre": "a", "version": "1", "editor": "", "ruta": "C:/Users/ana"}]},
])
def test_validar_rechaza_formas_invalidas(malo):
    with pytest.raises(ValueError):
        nucleo.validar(malo)


def test_en_texto_corta_la_lista_larga():
    inv = nucleo.armar("dpkg", [nucleo.programa(f"paquete{i:03}", "1.0") for i in range(120)])
    texto = nucleo.en_texto(inv)
    assert texto.startswith("Software instalado: 120 programas (leído de: dpkg)")
    assert "paquete049" in texto and "paquete050" not in texto and "... y 70 más" in texto
    assert nucleo.en_texto(nucleo.armar("rpm", [])) == "Software instalado: 0 programas (leído de: rpm)"


def test_guardar_csv_y_json(tmp_path):
    inv = nucleo.armar("registro", [nucleo.programa("Navegador, edición ñ", "1.2", "Ejemplo S.A.")])
    ruta = nucleo.guardar(inv, tmp_path / "sub" / "inv.csv", "windows")
    with ruta.open(encoding="utf-8-sig", newline="") as f:      # con BOM: Excel lo abre bien
        assert list(csv.DictReader(f)) == inv["programas"]
    doc = json.loads(nucleo.guardar(inv, tmp_path / "inv.json", "windows").read_text(encoding="utf-8"))
    assert (doc["formato"], doc["version_formato"], doc["plataforma"], doc["fuente"]) == \
        ("padrino-inventario", 1, "windows", "registro")
    assert doc["programas"] == inv["programas"]


# --- Windows: registro falso --------------------------------------------------------------

class RegistroFalso:
    """{(raíz, ruta, vista): {subclave: valores}}; HKU se lista con los SID."""

    def __init__(self, claves, sids=()):
        self.claves, self.sids = claves, list(sids)

    def subclaves(self, raiz, ruta, vista=0):
        if (raiz, ruta) == ("HKU", ""):
            return self.sids
        return list(self.claves.get((raiz, ruta, vista), {}))

    def valores(self, raiz, ruta, vista=0):
        base, _, sub = ruta.rpartition("\\")
        return self.claves.get((raiz, base, vista), {}).get(sub, {})


R = windows.RUTA
SID = "S-1-5-21-1-2-3-1001"


def _registro():
    return RegistroFalso({
        ("HKLM", R, 64): {
            "{A}": {"DisplayName": "Suite de oficina", "DisplayVersion": "16.0", "Publisher": "Ejemplo Corp"},
            "{B}": {"DisplayName": "Controlador oculto", "SystemComponent": 1},
            "{C}": {"DisplayName": "Actualización de la suite", "ParentKeyName": "{A}"},
            "{D}": {"DisplayVersion": "1.0"},                          # sin nombre: no se lista
        },
        ("HKLM", R, 32): {
            "Lector": {"DisplayName": "Lector PDF", "DisplayVersion": "11.2", "Publisher": "Ejemplo Inc"},
            "{A}": {"DisplayName": "Suite de oficina", "DisplayVersion": "16.0", "Publisher": "Ejemplo Corp"},
        },
        ("HKU", f"{SID}\\{R}", 0): {
            "App": {"DisplayName": "App de chat", "DisplayVersion": "3.1", "Publisher": "Ejemplo Ltd",
                    "InstallLocation": "C:\\Users\\ana\\AppData\\Local\\App"},
        },
        ("HKU", f"{SID}_Classes\\{R}", 0): {"X": {"DisplayName": "No se debe leer"}},
    }, sids=[".DEFAULT", SID, f"{SID}_Classes"])


def test_windows_lee_las_tres_ubicaciones_como_la_lista_de_windows():
    inv = windows.leer(_registro())
    assert inv["fuente"] == "registro"
    assert [p["nombre"] for p in inv["programas"]] == ["App de chat", "Lector PDF", "Suite de oficina"]


def test_windows_para_la_postura_incluye_lo_oculto_marcado_y_nunca_las_actualizaciones():
    inv = windows.leer(_registro(), incluir_ocultos=True)
    assert [(p["nombre"], p.get("oculto", False)) for p in inv["programas"]] == [
        ("App de chat", False), ("Controlador oculto", True), ("Lector PDF", False), ("Suite de oficina", False)]
    # el inventario normal (el del análisis) sigue sin lo oculto y con la forma del protocolo
    assert all(sorted(p) == ["editor", "nombre", "version"] for p in windows.leer(_registro())["programas"])


def test_un_acceso_remoto_oculto_lo_dice():
    from padrino.nucleo.postura import revisar_acceso_remoto

    registro = RegistroFalso({("HKLM", R, 64): {"SC": {
        "DisplayName": "ScreenConnect Client (0f1e2d3c4b5a6978)", "DisplayVersion": "24.3",
        "Publisher": "ScreenConnect Software", "SystemComponent": 1}}})
    assert windows.leer(registro)["programas"] == []                   # Windows no lo lista
    r = revisar_acceso_remoto(windows.leer(registro, incluir_ocultos=True)["programas"], "windows")
    assert r["estado"] == "riesgo" and "(oculto en Aplicaciones instaladas)" in r["detalle"]


def test_windows_no_guarda_rutas_ni_usuarios():
    texto = json.dumps(windows.leer(_registro()))
    assert "ana" not in texto and "AppData" not in texto and SID not in texto


def test_windows_sin_winreg_no_esta_disponible(monkeypatch):
    import builtins
    original = builtins.__import__

    def sin_winreg(nombre, *args, **kwargs):
        if nombre == "winreg":
            raise ImportError(nombre)
        return original(nombre, *args, **kwargs)
    monkeypatch.setattr(builtins, "__import__", sin_winreg)
    with pytest.raises(nucleo.InventarioNoDisponible):
        windows.leer()


# --- Linux: dpkg y rpm --------------------------------------------------------------------

DPKG = ("ii \tadduser\t3.137ubuntu1\tUbuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n"
        "rc \tviejo\t1.0\tAlguien <a@example.com>\n"                      # quitado: quedan sus archivos
        "hi \tretenido\t2.0\tMantenedor Uno <uno@example.com>\n"          # retenido, pero instalado
        "ii \tlibc6\t2.39-0ubuntu8\tUbuntu Developers <x@example.com>\n"
        "ii \tlibc6\t2.39-0ubuntu8\tUbuntu Developers <x@example.com>\n"  # amd64 e i386
        "línea rota\n")
RPM = ("bash\t5.2.26-3.fc40\tFedora Project\n"
       "gpg-pubkey\t1234abcd-5678\t(none)\n"
       "programa-local\t0.1-1\t(none)\n")


def test_dpkg_solo_instalados_y_sin_correos():
    inv = linux.armar("dpkg", linux.de_dpkg(DPKG))
    assert inv["programas"] == [
        {"nombre": "adduser", "version": "3.137ubuntu1", "editor": "Ubuntu Developers"},
        {"nombre": "libc6", "version": "2.39-0ubuntu8", "editor": "Ubuntu Developers"},
        {"nombre": "retenido", "version": "2.0", "editor": "Mantenedor Uno"},
    ]
    assert "@" not in json.dumps(inv)


def test_rpm_sin_llaves_y_sin_none():
    assert list(linux.de_rpm(RPM)) == [
        {"nombre": "bash", "version": "5.2.26-3.fc40", "editor": "Fedora Project"},
        {"nombre": "programa-local", "version": "0.1-1", "editor": ""},
    ]


def _ejecutar(salidas):
    def ejecutar(comando, **_):
        codigo, texto = salidas[comando[0]]
        return subprocess.CompletedProcess(comando, codigo, texto, "")
    return ejecutar


def test_leer_prefiere_dpkg_y_si_no_rpm():
    ambos = {"dpkg-query": (0, DPKG), "rpm": (0, RPM)}
    assert linux.leer(_ejecutar(ambos), lambda c: f"/usr/bin/{c}")["fuente"] == "dpkg"
    solo_rpm = lambda c: "/usr/bin/rpm" if c == "rpm" else None  # noqa: E731
    assert linux.leer(_ejecutar(ambos), solo_rpm)["fuente"] == "rpm"


def test_leer_sigue_si_un_gestor_no_tiene_paquetes():
    """rpm instalado en Debian (sin paquetes) no debe ganarle a dpkg, ni dpkg vacío a rpm."""
    assert linux.leer(_ejecutar({"dpkg-query": (0, ""), "rpm": (0, RPM)}), lambda c: c)["fuente"] == "rpm"
    assert linux.leer(_ejecutar({"dpkg-query": (2, DPKG), "rpm": (0, RPM)}), lambda c: c)["fuente"] == "rpm"


def test_leer_sin_gestor_no_esta_disponible():
    with pytest.raises(nucleo.InventarioNoDisponible):
        linux.leer(_ejecutar({}), lambda c: None)

    def falla(comando, **_):
        raise subprocess.TimeoutExpired(comando, 120)
    with pytest.raises(nucleo.InventarioNoDisponible):
        linux.leer(falla, lambda c: c)


# --- En el análisis -----------------------------------------------------------------------

def _analisis(**kwargs):
    return construir([], [], [], plataforma="linux", equipo="srv.example", generado=datetime(2026, 12, 1), **kwargs)


def test_el_analisis_solo_lleva_inventario_si_se_pide():
    assert "inventario" not in _analisis()            # los análisis de antes siguen igual
    inv = linux.armar("dpkg", linux.de_dpkg(DPKG))
    analisis = validar(_analisis(inventario=inv))
    assert analisis["inventario"] == inv


def test_validar_rechaza_un_inventario_mal_formado():
    analisis = _analisis(inventario={"fuente": "dpkg", "programas": [{"nombre": "a"}]})
    with pytest.raises(AnalisisInvalido, match="inventario"):
        validar(analisis)


# --- CLI ----------------------------------------------------------------------------------

@pytest.fixture
def inventario_falso(monkeypatch):
    inv = linux.armar("dpkg", linux.de_dpkg(DPKG))
    monkeypatch.setattr(linux, "leer", lambda: inv)
    del_registro = windows.leer(_registro())
    monkeypatch.setattr(windows, "leer", lambda: del_registro)
    return inv


@pytest.mark.parametrize("plataforma, primero", [("linux", "adduser"), ("windows", "App de chat")])
def test_cli_inventario(tmp_path, capsys, inventario_falso, plataforma, primero):
    salida = tmp_path / "inv.csv"
    assert padrino.main(["--plataforma", plataforma, "inventario", "--salida", str(salida)]) == 0
    texto = capsys.readouterr().out
    assert "Software instalado: 3 programas" in texto and primero in texto
    assert f"Inventario completo: {salida}" in texto and salida.is_file()


def test_cli_inventario_no_es_de_un_archivo(capsys, tmp_path):
    from tests.test_main import EJEMPLO_LINUX
    assert padrino.main(["inventario", "--desde-archivo", str(EJEMPLO_LINUX)]) == 1
    assert "no de un archivo de eventos" in capsys.readouterr().out


def test_cli_inventario_no_disponible(capsys, monkeypatch):
    def no_hay():
        raise nucleo.InventarioNoDisponible("no se encontraron paquetes de dpkg ni de rpm")
    monkeypatch.setattr(linux, "leer", no_hay)
    assert padrino.main(["--plataforma", "linux", "inventario"]) == 1
    assert "no se encontraron paquetes" in capsys.readouterr().out


def test_analizar_desde_archivo_con_inventario_lo_omite_y_lo_dice(tmp_path, capsys, inventario_falso):
    from tests.test_main import EJEMPLO_LINUX
    salida = tmp_path / "a.json"
    assert padrino.main(["analizar", "--desde-archivo", str(EJEMPLO_LINUX), "--inventario",
                         "--salida", str(salida)]) == 0
    assert "Sin inventario" in capsys.readouterr().out
    assert "inventario" not in json.loads(salida.read_text(encoding="utf-8"))


def test_comando_analizar_con_inventario(tmp_path, capsys, inventario_falso):
    """Sin --desde-archivo: se prueba la función del comando con eventos ya leídos."""
    import argparse

    from padrino.linux.cli import comando_analizar
    salida = tmp_path / "a.json"
    args = argparse.Namespace(inventario=True, desde_archivo=None, servidor=None, anonimizar=False,
                              salida=str(salida), fuente=None, buscar=None, origen_leido="journald")
    comando_analizar(args, [], False, None)
    from padrino.nucleo.analisis import cargar
    analisis = cargar(salida)
    assert analisis["inventario"] == inventario_falso
    assert "Software instalado: 3 programas (de dpkg)" in capsys.readouterr().out


@pytest.mark.parametrize("plataforma", ["windows", "linux"])
def test_ayuda_menciona_inventario(capsys, plataforma):
    assert padrino.main(["--plataforma", plataforma, "--help"]) == 0
    salida = capsys.readouterr().out
    assert "inventario" in salida and "--inventario" in salida
