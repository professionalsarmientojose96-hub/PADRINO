"""Genera la demo de un equipo para GitHub Pages (tarea 1.8), SOLO con datos sintéticos.

    python demo/generar.py _site

Escribe en la carpeta destino:
- windows.html y linux.html: el reporte de PADRINO con los eventos de ejemplo de cada
  plataforma, generado con el mismo comando que usaría cualquiera (`padrino reporte`);
- index.html: la portada, con una tarjeta por reporte (equipo, eventos, hallazgos y
  estado), calculada con el mismo motor de reglas que el reporte;
- flota.html: la vitrina de PADRINO Pro (tarea 2.6), una copia de demo/flota.html. Pro es
  privado y la CI no puede generarla: se genera en Pro con su flota sintética
  (datos/flota/vitrina.py) y se sube aquí ya hecha.

Sin anonimizar porque los datos son inventados: así la demo enseña cuentas e IPs de
ejemplo. Nunca le pases eventos reales.
"""

import os
import sys
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
VITRINA_PRO = Path(__file__).with_name("flota.html")
sys.path.insert(0, str(RAIZ))

from padrino import __version__  # noqa: E402
from padrino import main as padrino  # noqa: E402
from padrino.nucleo.reglas import evaluar  # noqa: E402
from padrino.nucleo.reporte import CARPETA, ESTADOS, NOMBRES_PLATAFORMA, esc  # noqa: E402

DEMOS = {   # plataforma: (archivo de ejemplo, relativo a la raíz; descripción del equipo)
    "windows": ("datos/windows/eventos_ejemplo.json", "Equipo de escritorio"),
    "linux": ("datos/linux/eventos_ejemplo.json", "Servidor"),
}


@contextmanager
def _en_raiz():
    """El reporte de Linux muestra la ruta del archivo tal cual: relativa, nunca la del equipo."""
    antes = os.getcwd()
    os.chdir(RAIZ)
    try:
        yield
    finally:
        os.chdir(antes)


def resumen(plataforma):
    """Equipo, eventos y hallazgos por gravedad del ejemplo de una plataforma."""
    if plataforma == "windows":
        from padrino.windows.archivo import cargar_eventos
        from padrino.windows.reglas.salud import REGLAS_SALUD
        from padrino.windows.reglas.seguridad import REGLAS_SEGURIDAD
        extras = []
    else:
        from padrino.linux.archivo import cargar_eventos
        from padrino.linux.arranques import apagados_inesperados
        from padrino.linux.reglas.salud import REGLAS_SALUD
        from padrino.linux.reglas.seguridad import REGLAS_SEGURIDAD
        extras = None
    eventos = cargar_eventos(RAIZ / DEMOS[plataforma][0])
    if extras is None:
        extras = list(apagados_inesperados(eventos))
    hallazgos = evaluar(eventos + extras, REGLAS_SALUD) + evaluar(eventos, REGLAS_SEGURIDAD)
    gravedades = Counter(h.gravedad for h in hallazgos)
    estado = "rojo" if gravedades["alta"] else "ambar" if gravedades["media"] else "verde"
    return {
        "plataforma": plataforma,
        "equipo": Counter(e["equipo"] for e in eventos).most_common(1)[0][0],
        "eventos": len(eventos),
        "hallazgos": len(hallazgos),
        "altas": gravedades["alta"],
        "estado": estado,
    }


def _tarjeta(r):
    p = r["plataforma"]
    titulo, frase, _ = ESTADOS[r["estado"]]
    return (f'    <article class="demo {p}">\n'
            f'      <span class="plataforma">{NOMBRES_PLATAFORMA[p]}</span>\n'
            f'      <h3>{esc(DEMOS[p][1])} · {esc(r["equipo"])}</h3>\n'
            f'      <p class="padrino"><b>{esc(titulo)}</b> · {esc(frase)}</p>\n'
            f'      <div class="cifras">'
            f'<div><b>{r["eventos"]:,}</b><span>eventos</span></div>'
            f'<div><b>{r["hallazgos"]}</b><span>hallazgos</span></div>'
            f'<div class="alta"><b>{r["altas"]}</b><span>graves</span></div></div>\n'
            f'      <a class="ver" href="{p}.html">Ver reporte de {NOMBRES_PLATAFORMA[p]}</a>\n'
            f'    </article>')


def generar(destino):
    destino = Path(destino).resolve()
    destino.mkdir(parents=True, exist_ok=True)
    resumenes = []
    for plataforma, (archivo, _) in DEMOS.items():
        with _en_raiz():
            codigo = padrino.main(["--plataforma", plataforma, "reporte", "--desde-archivo", archivo,
                                   "--sin-anonimizar", "--salida", str(destino / f"{plataforma}.html")])
        if codigo != 0:
            raise SystemExit(f"falló el reporte de {plataforma} (código {codigo})")
        resumenes.append(resumen(plataforma))

    pagina = (Path(__file__).with_name("portada.html").read_text(encoding="utf-8")
              .replace("{{CSS}}", (CARPETA / "estilos.css").read_text(encoding="utf-8"))
              .replace("{{TARJETAS}}", "\n".join(_tarjeta(r) for r in resumenes))
              .replace("{{VERSION}}", esc(__version__)))
    (destino / "index.html").write_text(pagina, encoding="utf-8")
    (destino / "flota.html").write_bytes(VITRINA_PRO.read_bytes())
    return resumenes


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    for r in generar(sys.argv[1]):
        print(f"{r['plataforma']}: {r['equipo']}, {r['eventos']} eventos, "
              f"{r['hallazgos']} hallazgos ({r['altas']} graves)")
