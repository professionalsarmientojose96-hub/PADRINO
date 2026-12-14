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
