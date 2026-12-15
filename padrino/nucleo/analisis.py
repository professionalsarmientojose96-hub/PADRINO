"""Análisis de un equipo: hallazgos y resumen, sin los eventos (tarea 2.1).

Es lo que sale de `padrino analizar` y lo que, desde la fase 3, el agente manda al
servidor: **los registros no salen del equipo**, solo esto. El formato está
documentado en docs/protocolo.md; quien lo cambie sube VERSION_FORMATO.

Por defecto va **sin anonimizar**: su destino es la flota de la propia empresa, donde
hay que saber qué equipo es cuál y qué IP bloquear, y donde la misma IP en dos equipos
se reconoce como la misma (los marcadores IP_1, IP_2... se numeran en cada equipo y no
se pueden comparar entre equipos). Con `anonimizar=True` sale para compartirlo fuera,
y el archivo lo dice en `anonimizado` para que nadie lo correlacione.
"""

import ipaddress
import json
import re
import socket
from collections import Counter
from datetime import datetime
from pathlib import Path

from padrino import __version__
from padrino.nucleo.anonimizar import Anonimizador
from padrino.nucleo.evento import PLATAFORMAS

FORMATO = "padrino-analisis"
VERSION_FORMATO = 1
GRAVEDADES = ("alta", "media", "baja")
CATEGORIAS = ("salud", "seguridad")
ESTADOS = ("rojo", "ambar", "verde")
CAMPOS = ("formato", "version_formato", "padrino", "generado", "equipo", "plataforma",
          "anonimizado", "periodo", "revisado", "resumen", "hallazgos")
CAMPOS_HALLAZGO = ("clave", "categoria", "titulo", "gravedad", "explicacion", "recomendacion",
                   "cantidad", "primero", "ultimo", "objetos", "ips", "rafagas")

_SEPARADORES = re.compile(r"[\s,;()\[\]<>\"']+")


class AnalisisInvalido(ValueError):
    """El archivo no es un análisis de PADRINO que esta versión sepa leer."""


def _fecha(f):
    return f.isoformat(timespec="seconds") if f else None


def ips_de(texto):
    """IPs (v4 y v6) que aparecen en un texto, sin las locales ni las genéricas."""
    encontradas = []
    for pieza in _SEPARADORES.split(texto or ""):
        candidata = pieza.rstrip(".:").split("%")[0]
        try:
            ip = ipaddress.ip_address(candidata)
        except ValueError:
            continue
        if not (ip.is_loopback or ip.is_unspecified or ip.is_multicast):
            encontradas.append(str(ip))
    return encontradas


def estado_de(hallazgos):
    """Semáforo: rojo con algo de gravedad alta, ámbar con media, verde si no."""
    gravedades = {h["gravedad"] for h in hallazgos}
    return "rojo" if "alta" in gravedades else "ambar" if "media" in gravedades else "verde"


def _acumular(destino, nombre, veces, primero, ultimo):
    """{nombre: [veces, primero, ultimo]}: suma las veces y amplía el rango de fechas."""
    if nombre in destino:
        actual = destino[nombre]
        actual[0] += veces
        actual[1], actual[2] = min(actual[1], primero), max(actual[2], ultimo)
    else:
        destino[nombre] = [veces, primero, ultimo]


def _lista(acumulado):
    """[[nombre, veces, primero, ultimo], ...] de más a menos veces, luego por nombre."""
    return [[nombre, n, _fecha(a), _fecha(b)]
            for nombre, (n, a, b) in sorted(acumulado.items(), key=lambda x: (-x[1][0], x[0]))]


def _por_objeto(h):
    """{objeto: [veces, primera, última]}, agrupando sin distinguir mayúsculas como por_objeto."""
    nombres, acumulado = {}, {}
    for e in h.eventos:
        objeto = h.regla.objeto(e)
        if objeto:
            nombre = nombres.setdefault(objeto.lower(), objeto)
            _acumular(acumulado, nombre, 1, e["fecha"], e["fecha"])
    return acumulado


def _hallazgo(h, categoria, anon):
    def oculto(texto):
        return anon.texto(texto) if anon else texto

    objetos, ips = {}, {}
    for objeto, (veces, primero, ultimo) in _por_objeto(h).items():
        _acumular(objetos, anon.objeto(h.regla.clave, objeto) if anon else objeto, veces, primero, ultimo)
        for ip in ips_de(objeto):
            _acumular(ips, oculto(ip), veces, primero, ultimo)
    regla = h.regla
    return {
        "clave": regla.clave,
        "categoria": categoria,
        "titulo": regla.titulo,
        "gravedad": h.gravedad,
        "explicacion": regla.explicacion,
        "recomendacion": regla.recomendacion,
        "cantidad": h.cantidad,
        "primero": _fecha(h.primero),
        "ultimo": _fecha(h.ultimo),
        "objetos": _lista(objetos),
        "ips": _lista(ips),
        "rafagas": [{"grupo": oculto(g), "inicio": _fecha(a), "fin": _fecha(b), "cantidad": n}
                    for g, a, b, n in h.rafagas_por_grupo],
    }


# Revisiones de la postura cuyo detalle nombra cuentas: al anonimizar solo queda cuántas
_POSTURA_CON_CUENTAS = {"administradores", "cuentas_sin_uso"}
# Revisiones cuyo detalle solo trae nombres y versiones de programas, como el inventario (que no
# se anonimiza): pasarlas por el anonimizador volvería "IP_1" una versión como 15.50.5.0
_POSTURA_SOLO_PROGRAMAS = {"acceso_remoto"}


def _postura_anonima(postura, anon):
    revisiones = []
    for r in postura["revisiones"]:
        detalle = r["detalle"]
        if r["clave"] in _POSTURA_CON_CUENTAS and detalle:
            detalle = "(cuentas ocultas al anonimizar)"
        if r["clave"] not in _POSTURA_SOLO_PROGRAMAS:
            detalle = anon.texto(detalle)
        revisiones.append({**r, "detalle": detalle})
    return {**postura, "revisiones": revisiones}


def construir(eventos, salud, seguridad, *, plataforma, desde=None, hasta=None,
              logs_revisados=(), seguridad_revisada=True, anonimizar=False, equipo=None,
              generado=None, anonimizador=None, inventario=None, postura=None):
    """Arma el análisis de un equipo a partir de sus eventos y hallazgos ya evaluados.

    Los eventos solo se usan para contar (total, por nivel, fuentes) y saber el equipo:
    ningún mensaje ni campo de un evento entra al resultado.
    """
    if plataforma not in PLATAFORMAS:
        raise ValueError(f"plataforma desconocida: {plataforma!r}")
    if equipo is None:
        equipos = Counter(e["equipo"] for e in eventos if e.get("equipo"))
        equipo = equipos.most_common(1)[0][0] if equipos else socket.gethostname()

    anon = None
    if anonimizar:
        anon = anonimizador or Anonimizador()
        anon.equipos.add(equipo)
        equipo = anon.marcador("EQUIPO", equipo)

    if anon and postura is not None:
        postura = _postura_anonima(postura, anon)
    hallazgos = ([_hallazgo(h, "salud", anon) for h in salud]
                 + [_hallazgo(h, "seguridad", anon) for h in seguridad])
    if hasta is None and eventos:
        hasta = max(e["fecha"] for e in eventos)
    por_gravedad = Counter(h["gravedad"] for h in hallazgos)
    return {
        "formato": FORMATO,
        "version_formato": VERSION_FORMATO,
        "padrino": __version__,
        "generado": _fecha(generado or datetime.now()),
        "equipo": equipo,
        "plataforma": plataforma,
        "anonimizado": bool(anonimizar),
        "periodo": {"desde": _fecha(desde), "hasta": _fecha(hasta)},
        "revisado": {"logs": list(logs_revisados), "seguridad": bool(seguridad_revisada)},
        "resumen": {
            "eventos": len(eventos),
            "por_nivel": dict(sorted(Counter(e["nivel"] for e in eventos).items())),
            "fuentes": len({e["fuente"] for e in eventos}),
            "estado": estado_de(hallazgos),
            "hallazgos": {g: por_gravedad[g] for g in GRAVEDADES},
        },
        "hallazgos": hallazgos,
        # Opcional: solo con `padrino analizar --inventario` (ver padrino.nucleo.inventario)
        **({"inventario": inventario} if inventario is not None else {}),
        # Opcional: solo con `padrino analizar --postura` (ver padrino.nucleo.postura)
        **({"postura": postura} if postura is not None else {}),
    }


def ruta_por_defecto(analisis, carpeta="salidas"):
    equipo = re.sub(r"[^\w.-]+", "_", analisis["equipo"]) or "equipo"
    fecha = analisis["generado"][:16].replace(":", "").replace("T", "_").replace("-", "")
    return Path(carpeta) / f"analisis_{equipo}_{fecha}.json"


def guardar(analisis, salida=None, carpeta="salidas"):
    ruta = Path(salida) if salida else ruta_por_defecto(analisis, carpeta)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text(json.dumps(analisis, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return ruta


def resumen_en_texto(analisis, ruta=None):
    """Lo que `padrino analizar` imprime al terminar."""
    from padrino.nucleo.reporte import ESTADOS, NOMBRES_PLATAFORMA

    r = analisis["resumen"]
    titulo, frase, _ = ESTADOS[r["estado"]]
    g = r["hallazgos"]
    ips = Counter()
    for h in analisis["hallazgos"]:
        if h["categoria"] == "seguridad":
            ips.update({ip: n for ip, n, *_ in h["ips"]})
    lineas = [
        f"PADRINO · Análisis de {analisis['equipo']} ({NOMBRES_PLATAFORMA[analisis['plataforma']]})",
        f"  Eventos revisados: {r['eventos']} · {titulo}. {frase}",
        f"  Hallazgos: {g['alta']} de gravedad alta, {g['media']} media, {g['baja']} baja",
    ]
    if ips:
        lineas.append("  IPs en hallazgos de seguridad: " + ", ".join(ip for ip, _ in ips.most_common(5))
                      + (f" y {len(ips) - 5} más" if len(ips) > 5 else ""))
    if "inventario" in analisis:
        inv = analisis["inventario"]
        lineas.append(f"  Software instalado: {len(inv['programas'])} programas (de {inv['fuente']})")
    if "postura" in analisis:
        from padrino.nucleo.postura import riesgos

        n = riesgos(analisis["postura"])
        lineas.append(f"  Postura: {n['alta']} riesgos de gravedad alta, {n['media']} media, {n['baja']} baja")
    if ruta:
        nota = ("anonimizado: no se puede unir con otros equipos" if analisis["anonimizado"] else
                "SIN anonimizar: es para la flota de tu empresa, no lo publiques")
        lineas.append(f"Análisis ({nota}): {ruta}")
    lineas.append("Solo lleva hallazgos y resumen: los eventos no salen del equipo.")
    return "\n".join(lineas)


def validar(analisis):
    """Regresa el análisis si tiene la forma de docs/protocolo.md; si no, AnalisisInvalido."""
    if not isinstance(analisis, dict) or analisis.get("formato") != FORMATO:
        raise AnalisisInvalido("no es un análisis de PADRINO (falta formato: padrino-analisis)")
    version = analisis.get("version_formato")
    if not isinstance(version, int) or version > VERSION_FORMATO:
        raise AnalisisInvalido(f"versión de formato {version!r}: esta versión de PADRINO "
                               f"lee hasta la {VERSION_FORMATO}")
    faltan = [c for c in CAMPOS if c not in analisis]
    if faltan:
        raise AnalisisInvalido(f"faltan campos: {', '.join(faltan)}")
    if analisis["plataforma"] not in PLATAFORMAS:
        raise AnalisisInvalido(f"plataforma desconocida: {analisis['plataforma']!r}")
    if analisis["resumen"].get("estado") not in ESTADOS:
        raise AnalisisInvalido("resumen.estado debe ser rojo, ambar o verde")
    for i, h in enumerate(analisis["hallazgos"]):
        faltan = [c for c in CAMPOS_HALLAZGO if c not in h]
        if faltan:
            raise AnalisisInvalido(f"hallazgo {i}: faltan campos: {', '.join(faltan)}")
        if h["gravedad"] not in GRAVEDADES or h["categoria"] not in CATEGORIAS:
            raise AnalisisInvalido(f"hallazgo {i} ({h['clave']}): gravedad o categoría inválida")
        for campo in ("objetos", "ips"):
            if not all(_entrada_valida(x) for x in h[campo]):
                raise AnalisisInvalido(f"hallazgo {i} ({h['clave']}): cada elemento de {campo} "
                                       "debe ser [nombre, veces, primero, ultimo]")
    if "inventario" in analisis:
        from padrino.nucleo.inventario import validar as validar_inventario

        try:
            validar_inventario(analisis["inventario"])
        except ValueError as e:
            raise AnalisisInvalido(str(e)) from e
    if "postura" in analisis:
        from padrino.nucleo.postura import validar as validar_postura

        try:
            validar_postura(analisis["postura"])
        except ValueError as e:
            raise AnalisisInvalido(str(e)) from e
    return analisis


def _entrada_valida(x):
    return (isinstance(x, list) and len(x) == 4 and isinstance(x[0], str)
            and isinstance(x[1], int) and isinstance(x[2], str) and isinstance(x[3], str))


def cargar(ruta):
    """Lee y valida un análisis guardado (lo usa PADRINO Pro para unir la flota)."""
    try:
        datos = json.loads(Path(ruta).read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as e:
        raise AnalisisInvalido(f"no es JSON válido ({e})") from e
    return validar(datos)
