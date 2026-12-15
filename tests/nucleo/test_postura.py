"""Formato común de la postura (R.4 y R.5) y su lugar en el análisis."""

import json

import pytest

from padrino.nucleo import postura as p
from padrino.nucleo.analisis import AnalisisInvalido, construir, validar as validar_analisis


def _postura():
    return p.armar({"nombre": "Windows 10 Pro", "version": "22H2", "compilacion": "19045.1",
                    "edicion": "Professional", "tipo": "Client"},
                   [p.revision("uac", "bien", "encendido"),
                    p.revision("auditoria", "sin_revisar", "se revisa como administrador"),
                    p.revision("firewall", "riesgo", "apagado en el perfil privado", gravedad="media"),
                    p.revision("smb1", "riesgo", "activo como servidor")])


def test_armar_ordena_riesgos_por_gravedad_luego_sin_revisar_luego_bien():
    assert [r["clave"] for r in _postura()["revisiones"]] == ["smb1", "firewall", "auditoria", "uac"]
    assert p.riesgos(_postura()) == {"alta": 1, "media": 1, "baja": 0}


def test_solo_un_riesgo_lleva_gravedad():
    assert p.revision("uac", "bien")["gravedad"] is None
    assert p.revision("uac", "sin_revisar", gravedad="alta")["gravedad"] is None
    assert p.revision("uac", "riesgo")["gravedad"] == "alta"       # la del catálogo


def test_revision_con_estado_o_clave_desconocidos_falla():
    with pytest.raises(ValueError):
        p.revision("uac", "regular")
    with pytest.raises(KeyError):
        p.revision("no_existe", "bien")


def test_validar_acepta_lo_que_arma_y_rechaza_lo_demas():
    assert p.validar(_postura())
    malas = [
        {"sistema": {}, "revisiones": []},
        {**_postura(), "revisiones": "nada"},
        {**_postura(), "revisiones": [{**_postura()["revisiones"][0], "estado": "regular"}]},
        {**_postura(), "revisiones": [{**_postura()["revisiones"][0], "gravedad": None}]},   # riesgo sin gravedad
        {**_postura(), "revisiones": [{**_postura()["revisiones"][3], "gravedad": "alta"}]},  # bien con gravedad
    ]
    for mala in malas:
        with pytest.raises(ValueError):
            p.validar(mala)


def test_en_texto_explica_solo_los_riesgos_y_avisa_lo_no_revisado():
    texto = p.en_texto(_postura())
    assert "Riesgos: 1 de gravedad alta, 1 media, 0 baja · 1 sin revisar" in texto
    assert "[ALTA ] SMBv1 desactivado: activo como servidor" in texto
    assert texto.count("Qué hacer:") == 2
    assert "no cuenta como bien" in texto
    assert all(len(linea) <= 100 for linea in texto.splitlines() if linea.startswith(" " * 8))


def test_la_postura_entra_al_analisis_solo_si_se_pide(tmp_path):
    sin = construir([], [], [], plataforma="windows", equipo="PC")
    con = construir([], [], [], plataforma="windows", equipo="PC", postura=_postura())
    assert "postura" not in sin and con["postura"] == _postura()
    assert validar_analisis(json.loads(json.dumps(con)))


def test_un_analisis_con_postura_mal_formada_no_se_acepta():
    mala = construir([], [], [], plataforma="windows", equipo="PC", postura={"sistema": {}, "revisiones": []})
    with pytest.raises(AnalisisInvalido, match="postura"):
        validar_analisis(mala)


def test_comando_no_se_corre_sobre_un_archivo(capsys):
    class Args:
        desde_archivo, servidor, salida = "eventos.json", None, None

    assert p.comando(Args(), leer=lambda: 1 / 0, plataforma="windows") == 1
    assert "sin --desde-archivo" in capsys.readouterr().out


def test_guardar_escribe_el_documento(tmp_path):
    ruta = p.guardar(_postura(), tmp_path / "x" / "postura.json", "windows")
    doc = json.loads(ruta.read_text(encoding="utf-8"))
    assert doc["formato"] == "padrino-postura" and doc["plataforma"] == "windows"
    assert p.validar({"sistema": doc["sistema"], "revisiones": doc["revisiones"]})


def test_al_anonimizar_la_postura_no_lleva_nombres_de_cuentas():
    postura = p.armar({}, [p.revision("administradores", "riesgo", "3 activos: ana, luis, soporte"),
                           p.revision("cuentas_sin_uso", "riesgo", "exempleado (último inicio: 2026-09-01)"),
                           p.revision("uac", "bien", "encendido")])
    a = construir([], [], [], plataforma="windows", equipo="PC", postura=postura, anonimizar=True)
    detalles = " ".join(r["detalle"] for r in a["postura"]["revisiones"])
    assert not any(n in detalles for n in ("ana", "luis", "soporte", "exempleado")), detalles
    assert a["postura"]["revisiones"][2]["detalle"] == "encendido"
    assert construir([], [], [], plataforma="windows", equipo="PC", postura=postura)["postura"] == postura


# --- Programas de acceso remoto (R.6) ----------------------------------------------

def _prog(nombre, version="1.0", editor=""):
    return {"nombre": nombre, "version": version, "editor": editor}


@pytest.mark.parametrize("nombre, editor, producto", [
    ("AnyDesk", "AnyDesk Software GmbH", "AnyDesk"),
    ("anydesk", "philandro Software GmbH", "AnyDesk"),                   # paquete .deb
    ("TeamViewer", "TeamViewer", "TeamViewer"),
    ("TeamViewer Host", "TeamViewer", "TeamViewer"),
    ("teamviewer-host", "TeamViewer GmbH", "TeamViewer"),
    ("RustDesk", "RustDesk", "RustDesk"),
    ("UltraViewer version 6.6", "DucFabulous", "UltraViewer"),
    ("ScreenConnect Client (1a2b3c4d5e6f7a8b)", "ScreenConnect Software", "ScreenConnect"),
    ("ConnectWise Control Client", "ConnectWise", "ScreenConnect"),
    ("Splashtop Streamer", "Splashtop Inc.", "Splashtop"),
    ("LogMeIn", "LogMeIn, Inc.", "LogMeIn"),
    ("GoTo Resolve Unattended", "GoTo", "GoTo Resolve"),
    ("Chrome Remote Desktop Host", "Google LLC", "Chrome Remote Desktop"),
    ("chrome-remote-desktop", "", "Chrome Remote Desktop"),
    ("TightVNC", "GlavSoft LLC.", "VNC"),
    ("UltraVNC", "uvnc bvba", "VNC"),
    ("RealVNC Server", "RealVNC", "VNC"),
    ("realvnc-vnc-server", "RealVNC Ltd", "VNC"),
    ("tigervnc-standalone-server", "Debian", "VNC"),
    ("x11vnc", "Debian", "VNC"),
    ("Ammyy Admin", "", "Ammyy Admin"),
    ("AeroAdmin", "AeroAdmin Inc.", "AeroAdmin"),
    ("Supremo", "NanoSystems S.r.l.", "Supremo"),
    ("Zoho Assist - Unattended Agent", "Zoho Corporation", "Zoho Assist"),
    ("RemotePC", "IDrive Inc.", "RemotePC"),
    ("DWAgent", "DWSNet s.r.l.", "DWService"),
    ("HopToDesk", "", "HopToDesk"),
    ("xrdp", "Debian Remote Maintainers", "xrdp"),
])
def test_reconoce_programas_de_acceso_remoto(nombre, editor, producto):
    [(encontrado, prog)] = p.acceso_remoto([_prog(nombre, editor=editor)])
    assert encontrado == producto and prog["nombre"] == nombre


@pytest.mark.parametrize("nombre, editor", [
    ("VNC Viewer 7.12.0", "RealVNC"),                 # solo conecta hacia afuera
    ("tigervnc-viewer", "Debian"),
    ("LogMeIn Hamachi", "LogMeIn, Inc."),             # una VPN
    ("Conexión a Escritorio remoto", "Microsoft Corporation"),
    ("Microsoft Remote Desktop", "Microsoft Corporation"),
    ("Supremo Pizza Manager", "Otra empresa"),        # el nombre solo no basta: falta el editor
    ("Google Chrome", "Google LLC"),
    ("python3-anydesktop", "Debian"),                 # inventado: anydesk dentro de otra palabra
    ("libxrdp", "Debian"),                            # inventado: xrdp debe ir al principio
])
def test_no_confunde_lo_que_no_deja_entrar(nombre, editor):
    assert p.acceso_remoto([_prog(nombre, editor=editor)]) == []


def test_acceso_remoto_sin_inventario_no_se_da_por_bueno():
    r = p.revisar_acceso_remoto(None, "windows")
    assert (r["estado"], r["gravedad"]) == ("sin_revisar", None)


def test_acceso_remoto_ninguno_esta_bien():
    r = p.revisar_acceso_remoto([_prog("Mozilla Firefox"), _prog("7-Zip")], "linux")
    assert r["estado"] == "bien" and str(len(p.ACCESO_REMOTO)) in r["detalle"]


def test_acceso_remoto_encontrado_es_riesgo_medio_con_nombre_y_version():
    programas = [_prog("TeamViewer", "15.50.5"), _prog("Mozilla Firefox"), _prog("AnyDesk", "8.0.8")]
    r = p.revisar_acceso_remoto(programas, "windows")
    assert (r["estado"], r["gravedad"]) == ("riesgo", "media")
    assert r["detalle"].startswith("AnyDesk 8.0.8, TeamViewer 15.50.5")
    assert "Mozilla" not in r["detalle"] and "teléfono" in r["recomendacion"]


def test_programas_instalados_tolera_que_no_haya_inventario():
    from padrino.nucleo.inventario import InventarioNoDisponible

    def falla():
        raise InventarioNoDisponible("sin gestor de paquetes")

    assert p.programas_instalados(falla) is None
    assert p.programas_instalados(lambda: None) is None
    assert p.programas_instalados(lambda: {"fuente": "dpkg", "programas": [_prog("x")]}) == [_prog("x")]


def test_al_anonimizar_las_versiones_del_acceso_remoto_no_se_vuelven_ips():
    progs = [_prog("TeamViewer", "15.50.5.0"), _prog("VNC Server", "7.12.1.0", "RealVNC")]
    postura = p.armar({}, [p.revisar_acceso_remoto(progs, "windows"),
                           p.revision("firewall", "riesgo", "abierto a 203.0.113.9", gravedad="media")])
    a = construir([], [], [], plataforma="windows", equipo="PC", postura=postura, anonimizar=True)
    detalles = {r["clave"]: r["detalle"] for r in a["postura"]["revisiones"]}
    assert detalles["acceso_remoto"].startswith("TeamViewer 15.50.5.0, VNC Server 7.12.1.0")
    assert "203.0.113.9" not in detalles["firewall"]           # las demás sí se anonimizan
