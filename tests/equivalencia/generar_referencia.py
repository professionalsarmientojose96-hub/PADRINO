"""Genera las referencias de equivalencia con el código ORIGINAL de AWELA y AWELO 4.0.0.

Uso (desde la raíz de PADRINO, con los dos repos extraídos en su tag):

    git -C ../Windows_Event_Logs_PY archive v4.0.0 | tar -x -C /tmp/awela
    git -C ../AWELO archive 4.0.0 | tar -x -C /tmp/awelo
    python tests/equivalencia/generar_referencia.py /tmp/awela /tmp/awelo

Escribe `referencia_awela.json` y `referencia_awelo.json` junto a este archivo, con dos
fotos cada una: los eventos de ejemplo y los casos de borde de las ráfagas
(`casos_limite_*.json`, de generar_casos_limite.py).
Solo hace falta repetirlo si cambian esos datos; las LTS no cambian.
"""

import json
import sys
from pathlib import Path

AQUI = Path(__file__).resolve().parent
RAIZ = AQUI.parents[1]
sys.path.insert(0, str(AQUI))

from foto import foto  # noqa: E402


def generar(carpeta_awela, carpeta_awelo):
    sys.path[:0] = [str(Path(carpeta_awela).resolve()), str(Path(carpeta_awelo).resolve())]

    import awelo
    import winlogs
    from awelo.anonimizar import Anonimizador as AnonAwelo
    from awelo.archivo import cargar_eventos as cargar_awelo
    from awelo.arranques import apagados_inesperados
    from awelo.reglas import evaluar as evaluar_awelo
    from awelo.reglas.salud import REGLAS_SALUD as SALUD_AWELO
    from awelo.reglas.seguridad import REGLAS_SEGURIDAD as SEGURIDAD_AWELO
    from winlogs.anonimizar import Anonimizador as AnonAwela
    from winlogs.archivo import cargar_eventos as cargar_awela
    from winlogs.reglas import evaluar as evaluar_awela
    from winlogs.reglas.salud import REGLAS_SALUD as SALUD_AWELA
    from winlogs.reglas.seguridad import REGLAS_SEGURIDAD as SEGURIDAD_AWELA

    for modulo, carpeta in ((winlogs, carpeta_awela), (awelo, carpeta_awelo)):
        assert modulo.__version__ == "4.0.0", (modulo.__name__, modulo.__version__)
        assert Path(modulo.__file__).resolve().is_relative_to(Path(carpeta).resolve()), modulo.__file__

    def awela(ruta):
        return foto(ruta, cargar_awela, evaluar_awela, SALUD_AWELA, SEGURIDAD_AWELA, AnonAwela)

    def awelo(ruta):
        return foto(ruta, cargar_awelo, evaluar_awelo, SALUD_AWELO, SEGURIDAD_AWELO, AnonAwelo,
                    extras_salud=apagados_inesperados)

    referencias = {
        "awela": {"ejemplo": awela(RAIZ / "datos" / "windows" / "eventos_ejemplo.json"),
                  "casos_limite": awela(AQUI / "casos_limite_windows.json")},
        "awelo": {"ejemplo": awelo(RAIZ / "datos" / "linux" / "eventos_ejemplo.json"),
                  "casos_limite": awelo(AQUI / "casos_limite_linux.json")},
    }
    for nombre, datos in referencias.items():
        datos = {"generado_con": f"{nombre.upper()} 4.0.0", **datos}
        ruta = AQUI / f"referencia_{nombre}.json"
        ruta.write_text(json.dumps(datos, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        for parte in ("ejemplo", "casos_limite"):
            f = datos[parte]
            print(f"{ruta.name} [{parte}]: {f['eventos']} eventos, {len(f['salud'])} de salud, "
                  f"{len(f['seguridad'])} de seguridad")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    generar(sys.argv[1], sys.argv[2])
