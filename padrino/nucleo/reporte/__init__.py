"""Reporte HTML común de PADRINO para Windows y Linux: un solo archivo con semáforo,
indicadores, resumen ejecutivo, gráficas y hallazgos de salud y seguridad.

Une los reportes de AWELA 4.0.0 y AWELO 4.0.0 (eran casi iguales) con identidad
propia: el sombrero del padrino y acento fucsia. Cada hallazgo muestra su
plataforma con el color de la familia (Windows verde azulado, Linux violeta).

Lo que depende de la plataforma sale de las plataformas del reporte:
- los niveles de las gráficas (Linux no tiene fallos de auditoría; Windows no
  tiene eventos críticos);
- el aviso cuando faltan permisos para la parte de seguridad (administrador
  para el log Security en Windows; root o grupo adm en Linux).

- Sin dependencias de Python: la página se arma con la librería estándar a partir
  de plantilla.html, estilos.css y graficas.js (todo queda dentro del archivo).
- Las gráficas usan Chart.js desde CDN; sin internet el resto se ve igual.
- "Guardar PDF" usa la impresión del navegador; los estilos de impresión dejan
  un resumen ejecutivo limpio en A4.
- Todo texto que viene de los eventos se escapa (html.escape): un nombre de
  cuenta escrito por un atacante no puede inyectar código en el reporte.
- Anonimizado por defecto, igual que las exportaciones.
"""

import html
import json
import re
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from padrino import __version__
from padrino.nucleo.anonimizar import Anonimizador
from padrino.nucleo.evento import PLATAFORMAS
from padrino.nucleo.reglas import GRAVEDADES, plataforma_del_evento

CARPETA = Path(__file__).parent
MESES = ("ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic")
DIAS_SEMANA = ("Lun", "Mar", "Mié", "Jue", "Vie", "Sáb", "Dom")
NOMBRES_PLATAFORMA = {"windows": "Windows", "linux": "Linux"}

# Niveles que cuentan como "problema", en orden de gravedad, con su nombre y color de gráfica
NIVELES_PROBLEMA = {
    "critico": ("eventos críticos", "Críticos", "--critico"),
    "error": ("errores", "Errores", "--alta"),
    "advertencia": ("advertencias", "Advertencias", "--media"),
    "auditoria_fallo": ("fallos de auditoría", "Fallos de auditoría", "--azul"),
}
NIVELES_POR_PLATAFORMA = {
    "windows": ("error", "advertencia", "auditoria_fallo"),
    "linux": ("critico", "error", "advertencia"),
}

# Si no se pudo revisar la seguridad: (detalle del indicador, aviso HTML)
SIN_SEGURIDAD = {
    "windows": ("log Security no revisado (falta admin)",
                'No se pudo leer el log <strong>Security</strong> de Windows (requiere '
                'administrador): faltan inicios de sesión, cuentas nuevas y cambios de privilegios. '
                'Para el análisis completo, genera el reporte desde una terminal abierta como '
                'administrador.'),
    "linux": ("sin permisos para la autenticación",
              'Sin permisos para leer toda la autenticación de Linux (sshd, sudo, su): faltan '
              'intentos de inicio de sesión, cuentas nuevas y cambios de privilegios. Para el '
              'análisis completo, genera el reporte con <code>sudo</code> o desde una cuenta del '
              'grupo <code>adm</code>.'),
}

ESTADOS = {
    "rojo": ("Requiere atención", "El padrino está preocupado.",
             "Hay hallazgos de gravedad alta que conviene revisar cuanto antes."),
    "ambar": ("Hay detalles que revisar", "El padrino anda pendiente.",
              "No hay nada grave, pero sí hallazgos de gravedad media."),
    "verde": ("Todo en orden", "El padrino está tranquilo.",
              "No se encontraron problemas conocidos en este periodo."),
}


def esc(texto):
    return html.escape(str(texto), quote=True)


def fecha_corta(f):
    return f"{f.day} {MESES[f.month - 1]} {f.year}"


def fecha_hora(f):
    return f"{fecha_corta(f)}, {f:%H:%M}"


def _orden(h):
    return (GRAVEDADES.index(h.gravedad), -h.cantidad)


def _plataformas_de(h):
    """Plataformas de un hallazgo: las de sus eventos o, si no se saben, las de su regla."""
    return h.plataformas or sorted(h.regla.plataformas)


def niveles_de(plataformas):
    """Niveles de problema que existen en estas plataformas, en orden de gravedad."""
    existentes = {n for p in plataformas for n in NIVELES_POR_PLATAFORMA[p]}
    return [n for n in NIVELES_PROBLEMA if n in existentes]


def descripcion_niveles(niveles):
    """["critico", "error", "advertencia"] → "Eventos críticos, errores y advertencias"."""
    nombres = [NIVELES_PROBLEMA[n][0] for n in niveles]
    texto = nombres[0] if len(nombres) == 1 else ", ".join(nombres[:-1]) + " y " + nombres[-1]
    return texto[:1].upper() + texto[1:]


class _Texto:
    """Aplica (o no) la anonimización a lo que sale de los eventos."""

    def __init__(self, anonimizar):
        self.anon = Anonimizador() if anonimizar else None

    def __call__(self, texto):
        return self.anon.texto(texto) if self.anon else texto

    def equipo(self, nombre):
        return self.anon.marcador("EQUIPO", nombre) if self.anon and nombre else nombre

    def objeto(self, clave, objeto):
        return self.anon.objeto(clave, objeto) if self.anon else objeto


# ---------------------------------------------------------------- piezas HTML

def _chips_plataforma(h):
    return "".join(f'<span class="plataforma {p}">{NOMBRES_PLATAFORMA[p]}</span>'
                   for p in _plataformas_de(h))


def _semaforo(hallazgos):
    gravedades = {h.gravedad for h in hallazgos}
    estado = "rojo" if "alta" in gravedades else "ambar" if "media" in gravedades else "verde"
    titulo, padrino, texto = ESTADOS[estado]
    altas = [h.regla.titulo for h in hallazgos if h.gravedad == "alta"]
    if altas:
        texto += " " + "; ".join(altas[:4]) + ("…" if len(altas) > 4 else "") + "."
    luces = "".join(f'<span class="luz {c}{" activa" if c == estado else ""}"></span>'
                    for c in ("rojo", "ambar", "verde"))
    return (f'<div class="semaforo {estado}" role="status">'
            f'<div class="luces" aria-hidden="true">{luces}</div>'
            f'<div class="estado"><h2>{esc(titulo)}</h2><p class="padrino">{esc(padrino)}</p>'
            f'<p>{esc(texto)}</p></div></div>')


def _kpi(etiqueta, valor, detalle, clase=""):
    return (f'    <div class="kpi {clase}"><div class="etiqueta">{esc(etiqueta)}</div>'
            f'<div class="valor">{esc(valor)}</div><div class="detalle">{esc(detalle)}</div></div>')


def _kpis(eventos, salud, seguridad, seguridad_revisada, plataformas):
    errores = sum(1 for e in eventos if e["nivel"] in ("critico", "error"))
    n_fuentes = len({e["fuente"] for e in eventos})

    def clase(hallazgos):
        g = {h.gravedad for h in hallazgos}
        return "alta" if "alta" in g else "media" if "media" in g else "ok"

    def detalle(hallazgos):
        altas = sum(1 for h in hallazgos if h.gravedad == "alta")
        return f"{altas} de gravedad alta" if altas else "ninguno grave"

    partes = [
        _kpi("Eventos revisados", f"{len(eventos):,}", f"de {n_fuentes} fuentes", "acento"),
        _kpi("Errores", f"{errores:,}", "eventos críticos o de error"),
        _kpi("Problemas de salud", len(salud), detalle(salud), clase(salud)),
    ]
    if seguridad_revisada:
        partes.append(_kpi("Alertas de seguridad", len(seguridad), detalle(seguridad), clase(seguridad)))
    else:
        falta = " · ".join(SIN_SEGURIDAD[p][0] for p in plataformas) or "sin permisos"
        partes.append(_kpi("Alertas de seguridad", "—", falta, "media"))
    return "\n".join(partes)


def _resumen(hallazgos, maximo=6, maximo_altas=10):
    """Todas las de gravedad alta (hasta 10) y, si queda lugar, las medias hasta `maximo`."""
    altas = [h for h in hallazgos if h.gravedad == "alta"][:maximo_altas]
    medias = [h for h in hallazgos if h.gravedad == "media"]
    importantes = altas + medias[:max(0, maximo - len(altas))]
    if not importantes:
        return '<p class="vacio">Sin acciones pendientes. Revisa de nuevo en unas semanas.</p>'
    items = []
    for h in importantes:
        veces = "vez" if h.cantidad == 1 else "veces"
        items.append(f'<li><span class="chip {h.gravedad}">{h.gravedad}</span> '
                     f'{_chips_plataforma(h)} '
                     f'<strong>{esc(h.regla.titulo)}</strong> — {h.cantidad} {veces}'
                     f'<span class="que">{esc(h.regla.recomendacion)}</span></li>')
    resto = len([h for h in hallazgos if h.gravedad in ("alta", "media")]) - len(importantes)
    extra = f'<p class="nota">… y {resto} hallazgos más abajo.</p>' if resto > 0 else ""
    return ('<p class="nota">Lo más importante primero: qué pasó y qué hacer.</p>'
            f'<ol class="acciones">{"".join(items)}</ol>{extra}')


def _hallazgo(h, texto, max_objetos=8):
    r = h.regla
    veces = "vez" if h.cantidad == 1 else "veces"
    if h.cantidad > 1:
        fechas = f"Del {fecha_corta(h.primero)} al {fecha_hora(h.ultimo)}"
    else:
        fechas = f"El {fecha_hora(h.ultimo)}"

    objetos = ""
    if h.por_objeto:
        lista = h.por_objeto.most_common(max_objetos)
        items = "".join(f"<li>{esc(texto.objeto(r.clave, nombre))}<b>{n}</b></li>" for nombre, n in lista)
        resto = len(h.por_objeto) - max_objetos
        if resto > 0:
            items += f"<li>y {resto} más</li>"
        objetos = f'<ul class="objetos">{items}</ul>'

    rafagas = ""
    lista_rafagas = h.rafagas_por_grupo
    if lista_rafagas:
        n, minutos = r.umbral
        lineas = "<br>".join(
            f"{fecha_hora(a)} a {b:%H:%M} — {c} intentos" + (f" desde {esc(texto(g))}" if g else "")
            for g, a, b, c in lista_rafagas[-5:])
        rafagas = (f'<div class="rafagas"><strong>Posible ataque de fuerza bruta:</strong> '
                   f'{len(lista_rafagas)} ráfaga(s) de {n} o más en {minutos} minutos.<br>{lineas}</div>')

    return (f'<article class="hallazgo {h.gravedad}"><header>'
            f'<span class="chip {h.gravedad}">{h.gravedad}</span>{_chips_plataforma(h)}'
            f'<h3>{esc(r.titulo)}</h3>'
            f'<span class="veces">{h.cantidad} {veces}</span></header>'
            f'<p class="fechas">{fechas}</p>{objetos}{rafagas}'
            f'<p>{esc(r.explicacion)}</p>'
            f'<p class="hacer"><strong>Qué hacer:</strong> {esc(r.recomendacion)}</p></article>')


def _lista_hallazgos(hallazgos, texto, vacio):
    if not hallazgos:
        return f'<p class="vacio">{esc(vacio)}</p>'
    return '<div class="hallazgos">' + "\n".join(_hallazgo(h, texto) for h in hallazgos) + "</div>"


def _mapa_calor(eventos, niveles):
    conteo = Counter((e["fecha"].weekday(), e["fecha"].hour)
                     for e in eventos if e["nivel"] in niveles)
    maximo = max(conteo.values(), default=0) or 1
    celdas = ['<div></div>'] + [f'<div class="hora">{h if h % 3 == 0 else ""}</div>' for h in range(24)]
    for d, dia in enumerate(DIAS_SEMANA):
        celdas.append(f'<div class="dia">{dia}</div>')
        for hora in range(24):
            n = conteo.get((d, hora), 0)
            celdas.append(f'<div class="celda" style="--n:{n / maximo:.2f}" '
                          f'title="{dia} {hora:02d}:00 — {n} eventos"></div>')
    return '<div class="calor">' + "".join(celdas) + "</div>"


def _datos_graficas(eventos, hallazgos_con_grupo, desde, hasta, niveles):
    inicio = (desde or min((e["fecha"] for e in eventos), default=hasta)).date()
    dias = [inicio + timedelta(days=i) for i in range((hasta.date() - inicio).days + 1)]
    indice = {d: i for i, d in enumerate(dias)}
    conteo = {nivel: [0] * len(dias) for nivel in niveles}
    for e in eventos:
        i = indice.get(e["fecha"].date())
        if i is not None and e["nivel"] in conteo:
            conteo[e["nivel"]][i] += 1
    return {
        "dias": [f"{d.day} {MESES[d.month - 1]}" for d in dias],
        "series": [{"nivel": n, "nombre": NIVELES_PROBLEMA[n][1], "color": NIVELES_PROBLEMA[n][2],
                    "datos": conteo[n]} for n in niveles],
        "hallazgos": [{"titulo": h.regla.titulo, "cantidad": h.cantidad, "gravedad": h.gravedad,
                       "grupo": grupo,
                       "plataforma": "/".join(NOMBRES_PLATAFORMA[p] for p in _plataformas_de(h))}
                      for grupo, h in hallazgos_con_grupo[:10]],   # los 10 más frecuentes
    }


# ---------------------------------------------------------------- reporte

def generar_html(eventos, salud, seguridad, *, desde=None, hasta=None, logs_revisados=(),
                 seguridad_revisada=True, anonimizar=True, generado=None, plataformas=None):
    """Arma el reporte completo y lo regresa como texto HTML.

    Args:
        eventos: todos los eventos revisados (para indicadores y gráficas).
        salud, seguridad: hallazgos de evaluar() con cada catálogo de reglas.
        desde, hasta: periodo analizado (desde=None = todo el historial).
        logs_revisados: nombres de los logs que sí se pudieron leer.
        seguridad_revisada: False si faltan permisos para la parte de seguridad
            (log Security en Windows; autenticación en Linux).
        plataformas: "windows" y/o "linux". Si no se da, se toma de los eventos.
    """
    if plataformas is None:
        plataformas = {plataforma_del_evento(e) for e in eventos} - {None}
    plataformas = [p for p in PLATAFORMAS if p in set(plataformas)]
    niveles = niveles_de(plataformas) if plataformas else list(NIVELES_PROBLEMA)

    texto = _Texto(anonimizar)
    generado = generado or datetime.now()
    hasta = hasta or max((e["fecha"] for e in eventos), default=generado)

    equipos = Counter(e["equipo"] for e in eventos if e.get("equipo"))
    equipo = texto.equipo(equipos.most_common(1)[0][0]) if equipos else "—"
    periodo = (f"{fecha_corta(desde)} – {fecha_corta(hasta)}" if desde
               else f"Todo el historial hasta {fecha_corta(hasta)}")

    todos = sorted(salud + seguridad, key=_orden)
    con_grupo = sorted([("Salud", h) for h in salud] + [("Seguridad", h) for h in seguridad],
                       key=lambda gh: -gh[1].cantidad)

    vacio_seg = ("Sin alertas de seguridad en este periodo." if seguridad_revisada else
                 "Sin alertas en lo revisado.")
    bloque_seg = _lista_hallazgos(seguridad, texto, vacio_seg)
    if not seguridad_revisada:
        avisos = [SIN_SEGURIDAD[p][1] for p in plataformas] or [
            "No se pudieron leer los registros de seguridad: faltan permisos."]
        bloque_seg = "".join(f'<p class="aviso">{a}</p>' for a in avisos) + bloque_seg

    privacidad = ("Los nombres de usuario, equipos e IPs se reemplazaron por marcadores "
                  "(USUARIO_1, EQUIPO_1, IP_1...)." if anonimizar else
                  "Reporte <strong>sin anonimizar</strong>: no lo compartas si viene de un equipo real.")

    datos = json.dumps(_datos_graficas(eventos, con_grupo, desde, hasta, niveles), ensure_ascii=False)
    datos = datos.replace("<", "\\u003c")   # nunca cerrar el <script> desde los datos

    piezas = {
        "VERSION": esc(__version__),
        "EQUIPO": esc(equipo),
        "PLATAFORMAS": esc(" y ".join(NOMBRES_PLATAFORMA[p] for p in plataformas) or "—"),
        "PERIODO": esc(periodo),
        "LOGS": esc(", ".join(logs_revisados) or "—"),
        "GENERADO": esc(fecha_hora(generado)),
        "NIVELES": esc(descripcion_niveles(niveles)),
        "SEMAFORO": _semaforo(todos),
        "KPIS": _kpis(eventos, salud, seguridad, seguridad_revisada, plataformas),
        "RESUMEN": _resumen(todos),
        "CALOR": _mapa_calor(eventos, niveles),
        "SALUD": _lista_hallazgos(salud, texto, "Sin problemas de salud conocidos en este periodo."),
        "SEGURIDAD": bloque_seg,
        "PRIVACIDAD": privacidad,
        "DATOS": datos,
        "CSS": (CARPETA / "estilos.css").read_text(encoding="utf-8"),
        "JS": (CARPETA / "graficas.js").read_text(encoding="utf-8"),
    }
    plantilla = (CARPETA / "plantilla.html").read_text(encoding="utf-8")
    # Una sola pasada: un texto de un evento que diga "{{CSS}}" no se vuelve a reemplazar
    return re.sub(r"\{\{(\w+)\}\}", lambda m: str(piezas[m.group(1)]), plantilla)


def guardar(pagina, salida=None, carpeta="salidas"):
    """Escribe el HTML y regresa la ruta. Por defecto: salidas/reporte_YYYYmmdd_HHMMSS.html"""
    ruta = Path(salida) if salida else Path(carpeta) / f"reporte_{datetime.now():%Y%m%d_%H%M%S}.html"
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text(pagina, encoding="utf-8")
    return ruta
