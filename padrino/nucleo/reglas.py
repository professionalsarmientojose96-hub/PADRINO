"""Motor de reglas común: convierte eventos sueltos en hallazgos agrupados.

Una *regla* describe un problema conocido (cómo reconocer el evento, qué tan
grave es y qué hacer). Al evaluar las reglas sobre una lista de eventos se
obtienen *hallazgos*: un hallazgo junta todos los eventos de una misma regla,
cuenta cuántas veces pasó y, si la regla sabe extraer un "objeto" (la
aplicación que falló, el servicio que se cayó, la cuenta que intentó
entrar...), cuenta también cuántas veces fue cada uno.

Dos formas de reconocer un evento:
- Windows (de AWELA): Event ID + fuente. Los Event IDs se repiten entre
  fuentes (el 1001 es un pantallazo azul si viene de BugCheck, pero un log
  cualquiera si viene de otra app), por eso se comparan los dos. El nivel se
  ignora: Windows marca algunos eventos críticos (Kernel-Power 41) como "info".
- Linux (de AWELO): fuente + patrón de texto. No hay Event IDs, así que la
  regla da expresiones regulares (`patrones`) que se buscan en el mensaje. Si
  un patrón tiene un grupo con nombre `objeto`, ese grupo es el objeto.

Un atributo vacío acepta cualquier valor: sin `fuentes`, cualquier fuente;
sin `logs`, cualquier log; sin `plataformas`, cualquier plataforma.

`plataformas` evita que una regla de una plataforma se dispare con eventos de
la otra cuando se evalúan juntos (p. ej. "No space left on device" en un
mensaje de Windows). Los eventos que no traen "plataforma" (los de AWELA) la
toman del nombre del log.

Extras para reglas de seguridad:
- `condicion`: filtro adicional (p. ej. solo inicios de sesión remotos).
- `obtener_objeto`: saca el objeto de los campos crudos del evento ("datos"),
  que no cambian con el idioma de Windows.
- `umbral`: (n, minutos). Si hay n eventos o más dentro de esa ventana, el
  hallazgo sube a `gravedad_umbral` (p. ej. muchos inicios fallidos seguidos
  = posible ataque de fuerza bruta).
- `rafagas_por`: evento -> texto. Si se da, las ráfagas se cuentan por separado
  para cada valor (p. ej. por IP de origen: 5 fallos desde la misma IP).

Une los motores de AWELA 4.0.0 y AWELO 4.0.0 (el de AWELO ya extendía al de AWELA).
"""

import re
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import timedelta
from typing import Callable, Optional

from .evento import PLATAFORMAS, plataforma_de_log

GRAVEDADES = ("alta", "media", "baja")


def dato(evento, posicion):
    """Campo crudo `posicion` del evento; "" si no existe o viene vacío ("-")."""
    datos = evento.get("datos") or []
    valor = datos[posicion].strip() if posicion < len(datos) else ""
    return "" if valor == "-" else valor


def plataforma_del_evento(evento):
    """La plataforma del evento, o la que corresponde a su log si no la trae."""
    return evento.get("plataforma") or plataforma_de_log(evento.get("log"))


@dataclass(frozen=True)
class Regla:
    clave: str                 # identificador corto, p. ej. "apagado_inesperado"
    titulo: str                # texto que ve la persona
    gravedad: str              # "alta", "media" o "baja"
    explicacion: str           # qué significa, en lenguaje sencillo
    recomendacion: str         # qué hacer
    ids: frozenset = frozenset()       # Event IDs (Windows); vacío = no se usan
    fuentes: frozenset = frozenset()   # fuentes válidas, en minúsculas; vacío = cualquiera
    patrones: tuple = ()       # regex sobre el mensaje (Linux); basta con que una coincida
    logs: frozenset = frozenset()      # logs válidos; vacío = cualquiera
    plataformas: frozenset = frozenset()   # "windows", "linux"; vacío = cualquiera
    extraer: tuple = ()        # regex con un grupo: el "objeto" (app, servicio, disco...)
    condicion: Optional[Callable] = None        # evento -> bool
    obtener_objeto: Optional[Callable] = None   # evento -> str ("" = no se sabe)
    umbral: Optional[tuple] = None              # (n, minutos)
    gravedad_umbral: Optional[str] = None
    rafagas_por: Optional[Callable] = None      # evento -> str (agrupa las ráfagas)

    def __post_init__(self):
        if self.gravedad not in GRAVEDADES:
            raise ValueError(f"{self.clave}: gravedad desconocida {self.gravedad!r}")
        if self.gravedad_umbral is not None and self.gravedad_umbral not in GRAVEDADES:
            raise ValueError(f"{self.clave}: gravedad_umbral desconocida {self.gravedad_umbral!r}")
        if not self.plataformas <= set(PLATAFORMAS):
            raise ValueError(f"{self.clave}: plataformas desconocidas {set(self.plataformas)}")

    def coincide(self, evento):
        return ((not self.plataformas or plataforma_del_evento(evento) in self.plataformas)
                and (not self.ids or evento["event_id"] in self.ids)
                and (not self.fuentes or evento["fuente"].lower() in self.fuentes)
                and (not self.logs or evento["log"] in self.logs)
                and (not self.patrones or self._patron(evento) is not None)
                and (self.condicion is None or self.condicion(evento)))

    def _patron(self, evento):
        """Primera coincidencia de los patrones en el mensaje (sin distinguir mayúsculas)."""
        for patron in self.patrones:
            m = re.search(patron, evento["mensaje"], flags=re.IGNORECASE)
            if m:
                return m
        return None

    def objeto(self, evento):
        """Qué aplicación/servicio/cuenta causó el evento, si se puede saber."""
        if self.obtener_objeto is not None:
            obj = self.obtener_objeto(evento)
            if obj:
                return obj
        m = self._patron(evento) if self.patrones else None
        if m and "objeto" in m.re.groupindex and m.group("objeto"):
            return m.group("objeto").strip().rstrip(".,")
        for patron in self.extraer:
            m = re.search(patron, evento["mensaje"], flags=re.IGNORECASE)
            if m:
                return m.group(1).strip().rstrip(".,")
        return None


def de_plataforma(plataforma, reglas):
    """Las mismas reglas, marcadas como de una sola plataforma."""
    return tuple(replace(r, plataformas=frozenset({plataforma})) for r in reglas)


def rafagas(fechas, n, minutos):
    """Periodos con `n` o más eventos dentro de cualquier ventana de `minutos`.

    Las ventanas que se enciman se juntan en una sola ráfaga.
    Regresa [(inicio, fin, cantidad), ...] en orden cronológico.
    """
    fechas = sorted(fechas)
    ventana = timedelta(minutes=minutos)
    tramos, inicio = [], 0
    for fin in range(len(fechas)):
        while fechas[fin] - fechas[inicio] > ventana:
            inicio += 1
        if fin - inicio + 1 >= n:
            if tramos and inicio <= tramos[-1][1]:
                tramos[-1][1] = fin            # sigue la misma ráfaga
            else:
                tramos.append([inicio, fin])
    return [(fechas[a], fechas[b], b - a + 1) for a, b in tramos]


@dataclass
class Hallazgo:
    regla: Regla
    eventos: list = field(default_factory=list)

    @property
    def cantidad(self):
        return len(self.eventos)

    @property
    def ultimo(self):
        return max(e["fecha"] for e in self.eventos)

    @property
    def primero(self):
        return min(e["fecha"] for e in self.eventos)

    @property
    def plataformas(self):
        """Plataformas de los eventos del hallazgo, en orden alfabético."""
        return sorted({plataforma_del_evento(e) or "" for e in self.eventos} - {""})

    @property
    def por_objeto(self):
        """Counter {objeto: veces}. Agrupa sin distinguir mayúsculas."""
        nombres, conteo = {}, Counter()
        for e in self.eventos:
            obj = self.regla.objeto(e)
            if obj:
                clave = obj.lower()
                nombres.setdefault(clave, obj)
                conteo[nombres[clave]] += 1
        return conteo

    @property
    def rafagas_por_grupo(self):
        """[(grupo, inicio, fin, cantidad), ...] en orden cronológico.

        Sin `rafagas_por` en la regla, el grupo es "" y se cuentan todos juntos.
        """
        if not self.regla.umbral:
            return []
        n, minutos = self.regla.umbral
        fechas = {}
        for e in self.eventos:
            grupo = self.regla.rafagas_por(e) if self.regla.rafagas_por else ""
            fechas.setdefault(grupo or "", []).append(e["fecha"])
        encontradas = [(grupo, *r) for grupo, lista in fechas.items()
                       for r in rafagas(lista, n, minutos)]
        return sorted(encontradas, key=lambda r: r[1])

    @property
    def rafagas(self):
        """[(inicio, fin, cantidad), ...] en orden cronológico."""
        return [r[1:] for r in self.rafagas_por_grupo]

    @property
    def gravedad(self):
        """La de la regla, o `gravedad_umbral` si se superó el umbral."""
        if self.regla.gravedad_umbral and self.rafagas:
            return self.regla.gravedad_umbral
        return self.regla.gravedad


def evaluar(eventos, reglas):
    """Aplica las reglas y regresa los hallazgos, del más grave al menos grave.

    Dentro de la misma gravedad, primero los que pasaron más veces. Un evento
    cuenta para una sola regla: la primera que coincide.

    Windows y Linux comparten claves (`inicio_fallido` es RDP en uno y SSH en
    el otro), así que los hallazgos se agrupan por clave **y** plataformas de
    la regla: evaluadas juntas, cada plataforma conserva su propio hallazgo.
    """
    hallazgos = {}
    for evento in eventos:
        for regla in reglas:
            if regla.coincide(evento):
                llave = (regla.clave, regla.plataformas)
                hallazgos.setdefault(llave, Hallazgo(regla)).eventos.append(evento)
                break
    return sorted(
        hallazgos.values(),
        key=lambda h: (GRAVEDADES.index(h.gravedad), -h.cantidad),
    )
