"""Pruebas de equivalencia (tarea 1.7): con los eventos de ejemplo de AWELA y de AWELO,
PADRINO da exactamente los mismos hallazgos y la misma anonimización que las LTS.

Las referencias (`referencia_awela.json`, `referencia_awelo.json`) se generaron con el
código ORIGINAL de AWELA 4.0.0 y AWELO 4.0.0 (ver generar_referencia.py). Así la CI
compara contra las LTS sin necesitar sus repos.

Los únicos cambios permitidos están en CAMBIOS_INTENCIONALES: si PADRINO cambia algo
más, esta prueba falla y hay que decidir si es un error o agregarlo aquí, con su motivo.
"""

import json
from pathlib import Path

import pytest

from padrino.linux.archivo import cargar_eventos as cargar_linux
from padrino.linux.arranques import apagados_inesperados
from padrino.linux.reglas.salud import REGLAS_SALUD as SALUD_LINUX
from padrino.linux.reglas.seguridad import REGLAS_SEGURIDAD as SEGURIDAD_LINUX
from padrino.nucleo.anonimizar import Anonimizador
from padrino.nucleo.reglas import evaluar
from padrino.windows.archivo import cargar_eventos as cargar_windows
from padrino.windows.reglas.salud import REGLAS_SALUD as SALUD_WINDOWS
from padrino.windows.reglas.seguridad import REGLAS_SEGURIDAD as SEGURIDAD_WINDOWS
from tests.equivalencia.foto import foto

AQUI = Path(__file__).resolve().parent
DATOS = AQUI.parents[1] / "datos"

# Cambios decididos a propósito respecto a las LTS: {plataforma: {clave LTS: clave PADRINO}}
CAMBIOS_INTENCIONALES = {
    # Tarea 1.3: una sola clave para el sistema de archivos dañado en Windows y Linux
    "awela": {"ntfs_danado": "fs_danado"},
    "awelo": {},
}

# Reglas que las LTS no tienen (PADRINO 0.3, fase R). Con los ejemplos congelados no se
# disparan, así que el resto de la comparación sigue igual de estricta.
REGLAS_NUEVAS = {
    "windows": {"amenaza_detectada", "amenaza_sin_eliminar", "antivirus_apagado",
                "antivirus_alterado", "antivirus_sin_actualizar", "auditoria_cambiada",
                "tarea_creada", "copias_borradas",
                # 0.3, R.8: Copias de seguridad de Windows Server
                "respaldo_fallido", "respaldo_danado", "respaldo_con_errores", "respaldo_desactivado"},
    "linux": set(),
}

ARCHIVOS = {
    # Copias congeladas de los ejemplos de la 0.2, sobre los que se generaron las referencias:
    # los ejemplos de datos/ crecen con las reglas nuevas y ya no son lo que vieron las LTS.
    ("awela", "ejemplo"): AQUI / "ejemplo_windows_lts.json",
    ("awela", "casos_limite"): AQUI / "casos_limite_windows.json",
    ("awelo", "ejemplo"): AQUI / "ejemplo_linux_lts.json",
    ("awelo", "casos_limite"): AQUI / "casos_limite_linux.json",
}


def _padrino(nombre, parte):
    ruta = ARCHIVOS[(nombre, parte)]
    if nombre == "awela":
        return foto(ruta, cargar_windows, evaluar, SALUD_WINDOWS, SEGURIDAD_WINDOWS, Anonimizador)
    return foto(ruta, cargar_linux, evaluar, SALUD_LINUX, SEGURIDAD_LINUX, Anonimizador,
                extras_salud=apagados_inesperados)


def _referencia(nombre, parte="ejemplo"):
    datos = json.loads((AQUI / f"referencia_{nombre}.json").read_text(encoding="utf-8"))
    assert datos["generado_con"] == f"{nombre.upper()} 4.0.0"
    datos = datos[parte]
    for grupo in ("salud", "seguridad"):
        for h in datos[grupo]:
            h["clave"] = CAMBIOS_INTENCIONALES[nombre].get(h["clave"], h["clave"])
    return datos


@pytest.fixture(scope="module", params=list(ARCHIVOS), ids=lambda p: "-".join(p))
def par(request):
    nombre, parte = request.param
    return f"{nombre}/{parte}", _referencia(nombre, parte), _padrino(nombre, parte)


def test_mismos_eventos(par):
    _, lts, padrino = par
    assert padrino["eventos"] == lts["eventos"]


@pytest.mark.parametrize("grupo", ["salud", "seguridad"])
def test_mismos_hallazgos_en_el_mismo_orden(par, grupo):
    nombre, lts, padrino = par
    assert [h["clave"] for h in padrino[grupo]] == [h["clave"] for h in lts[grupo]], nombre


@pytest.mark.parametrize("grupo", ["salud", "seguridad"])
def test_cada_hallazgo_es_identico_campo_por_campo(par, grupo):
    """Gravedad, cantidad, fechas, objetos, ráfagas y textos: nada cambia."""
    nombre, lts, padrino = par
    for esperado, obtenido in zip(lts[grupo], padrino[grupo]):
        distintos = {k: (esperado[k], obtenido[k]) for k in esperado if esperado[k] != obtenido[k]}
        assert not distintos, f"{nombre} {esperado['clave']}: {distintos}"


def test_misma_anonimizacion(par):
    nombre, lts, padrino = par
    assert padrino["anonimizacion_sha256"] == lts["anonimizacion_sha256"], nombre


def test_las_referencias_cubren_todas_las_reglas():
    """Si una regla no aparece en los ejemplos, su equivalencia no se estaría probando."""
    awela, awelo = _referencia("awela"), _referencia("awelo")
    probadas_windows = {h["clave"] for h in awela["salud"] + awela["seguridad"]}
    probadas_linux = {h["clave"] for h in awelo["salud"] + awelo["seguridad"]}
    assert probadas_windows == {r.clave for r in SALUD_WINDOWS + SEGURIDAD_WINDOWS} - REGLAS_NUEVAS["windows"]
    assert probadas_linux == {r.clave for r in SALUD_LINUX + SEGURIDAD_LINUX} - REGLAS_NUEVAS["linux"]


def test_las_reglas_nuevas_existen_y_no_estan_en_las_lts():
    """Una clave en REGLAS_NUEVAS que no existe, o que sí estaba en las LTS, es un error."""
    awela, awelo = _referencia("awela"), _referencia("awelo")
    lts = {"windows": {h["clave"] for h in awela["salud"] + awela["seguridad"]},
           "linux": {h["clave"] for h in awelo["salud"] + awelo["seguridad"]}}
    reglas = {"windows": {r.clave for r in SALUD_WINDOWS + SEGURIDAD_WINDOWS},
              "linux": {r.clave for r in SALUD_LINUX + SEGURIDAD_LINUX}}
    for plataforma, nuevas in REGLAS_NUEVAS.items():
        assert nuevas <= reglas[plataforma] and not nuevas & lts[plataforma], plataforma


def test_hay_rafagas_y_objetos_en_las_referencias():
    """Sin ráfagas ni objetos en la referencia, esas partes no se compararían."""
    for nombre in ("awela", "awelo"):
        hallazgos = _referencia(nombre)["seguridad"] + _referencia(nombre)["salud"]
        assert any(h["rafagas"] for h in hallazgos), nombre
        assert any(h["objetos"] for h in hallazgos), nombre


@pytest.mark.parametrize("nombre", ["awela", "awelo"])
def test_casos_limite_dan_las_rafagas_que_dice_la_regla(nombre):
    """Comprobación independiente de las LTS: 5 en 10 minutos (borde incluido) es ráfaga; 4, o
    5 en 11 minutos, no. Si las LTS y PADRINO coincidieran en un error, esto lo notaría."""
    (h,) = _padrino(nombre, "casos_limite")["seguridad"]
    assert h["clave"] == "inicio_fallido" and h["cantidad"] == 19 and h["gravedad"] == "alta"
    duraciones = sorted((r[3], r[2][11:16], r[1][11:16]) for r in h["rafagas"])
    assert duraciones == [(5, "03:09", "03:00"), (5, "03:10", "03:00")]   # casos A y C
    if nombre == "awelo":
        assert sorted(r[0] for r in h["rafagas"]) == ["198.51.100.30", "203.0.113.10"]
