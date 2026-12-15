"""Catálogo único de hallazgos: completo, sin claves viejas y coherente con las reglas."""

import re
from collections import Counter

import pytest

from padrino.linux.reglas.salud import REGLAS_SALUD as SALUD_LINUX
from padrino.linux.reglas.seguridad import REGLAS_SEGURIDAD as SEGURIDAD_LINUX
from padrino.nucleo import catalogo
from padrino.nucleo.reglas import Regla
from padrino.windows.reglas.salud import REGLAS_SALUD as SALUD_WINDOWS
from padrino.windows.reglas.seguridad import REGLAS_SEGURIDAD as SEGURIDAD_WINDOWS

POR_GRUPO = {
    ("windows", "salud"): SALUD_WINDOWS, ("windows", "seguridad"): SEGURIDAD_WINDOWS,
    ("linux", "salud"): SALUD_LINUX, ("linux", "seguridad"): SEGURIDAD_LINUX,
}


def _regla(clave, gravedad="alta"):
    return Regla(clave=clave, titulo="x", gravedad=gravedad, explicacion="", recomendacion="")


def test_cada_entrada_tiene_exactamente_una_regla_por_plataforma():
    """El catálogo no lista claves que ninguna regla usa, ni le falta ninguna.

    Las derivadas (fuera_de_horario) no están en los archivos de reglas: las prueba test_horario.
    """
    usadas = Counter((r.clave, p, c) for (p, c), reglas in POR_GRUPO.items() for r in reglas)
    esperadas = Counter((e.clave, p, e.categoria)
                        for e in catalogo.CATALOGO.values() if not e.derivada for p in e.plataformas)
    assert usadas == esperadas


def test_cuantas_reglas_hay():
    assert len(SALUD_WINDOWS) + len(SEGURIDAD_WINDOWS) == 21 + 8 + 4   # 0.3: Defender, ransomware, respaldos
    assert len(SALUD_LINUX) + len(SEGURIDAD_LINUX) == 24
    compartidas = [e.clave for e in catalogo.CATALOGO.values() if len(e.plataformas) == 2]
    assert len(compartidas) == 14                                   # 0.3: fuera_de_horario
    assert [e.clave for e in catalogo.CATALOGO.values() if e.derivada] == ["fuera_de_horario"]


def test_ntfs_danado_se_unifico_como_fs_danado():
    assert "ntfs_danado" not in catalogo.CATALOGO
    assert catalogo.entrada("fs_danado").plataformas == ("windows", "linux")
    assert any(r.clave == "fs_danado" for r in SALUD_WINDOWS)


def test_gravedad_distinta_entre_plataformas_lleva_nota():
    for e in catalogo.CATALOGO.values():
        if len({g for _, g in e.gravedades}) > 1:
            assert e.nota, f"{e.clave}: explica en la nota por qué cambia la gravedad"
    assert catalogo.entrada("inicio_fallido").gravedad("windows") == "baja"
    assert catalogo.entrada("inicio_fallido").gravedad("linux") == "media"


def test_titulos_comunes_sin_detalles_de_plataforma():
    for e in catalogo.CATALOGO.values():
        if len(e.plataformas) == 2:
            assert not re.search(r"SSH|Escritorio remoto|RDP|Windows|Linux|NTFS|EXT4", e.titulo), e.clave


def test_categorias_y_gravedades_validas():
    for e in catalogo.CATALOGO.values():
        assert e.categoria in catalogo.CATEGORIAS
        assert e.plataformas and set(e.plataformas) <= {"windows", "linux"}
        assert {g for _, g in e.gravedades} <= {"alta", "media", "baja"}


def test_titulo_comun_y_respaldo():
    assert catalogo.titulo("inicio_remoto") == "Inicio de sesión remoto"
    assert catalogo.titulo("no_existe") == "no_existe"
    assert catalogo.entrada("no_existe") is None


# --- reglas_de rechaza lo que no coincide -----------------------------------

@pytest.mark.parametrize("plataforma, categoria, regla, mensaje", [
    ("windows", "salud", _regla("ntfs_danado"), "no está en el catálogo"),
    ("windows", "seguridad", _regla("apagado_inesperado"), "es de salud"),
    ("windows", "salud", _regla("kernel_panic"), "no la tiene para windows"),
    ("linux", "salud", _regla("apagado_inesperado", "media"), "el catálogo dice 'alta'"),
])
def test_reglas_de_rechaza(plataforma, categoria, regla, mensaje):
    with pytest.raises(catalogo.FueraDeCatalogo, match=mensaje):
        catalogo.reglas_de(plataforma, categoria, (regla,))


def test_reglas_de_rechaza_categoria_desconocida():
    with pytest.raises(ValueError, match="categoría"):
        catalogo.reglas_de("linux", "rendimiento", ())


def test_reglas_de_marca_la_plataforma():
    (regla,) = catalogo.reglas_de("linux", "salud", (_regla("kernel_panic"),))
    assert regla.plataformas == frozenset({"linux"})
