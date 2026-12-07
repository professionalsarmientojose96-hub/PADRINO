"""Motor de reglas: convierte eventos sueltos en hallazgos agrupados.

Una *regla* describe un problema conocido (qué Event IDs y fuentes lo
indican, qué tan grave es y qué hacer). Al evaluar las reglas sobre una lista
de eventos se obtienen *hallazgos*: un hallazgo junta todos los eventos de una
misma regla, cuenta cuántas veces pasó y, si la regla sabe extraer un
"objeto" (la aplicación que falló, el servicio que se cayó, la cuenta que
intentó entrar...), cuenta también cuántas veces fue cada uno.

Importante: los Event IDs se repiten entre fuentes (el 1001 es un pantallazo
azul si viene de BugCheck, pero un log cualquiera si viene de otra app), por
eso cada regla compara ID **y** fuente. El nivel se ignora: Windows marca
algunos eventos críticos (como Kernel-Power 41) con nivel "info".

Extras para reglas de seguridad:
- `condicion`: filtro adicional (p. ej. solo inicios de sesión remotos).
- `obtener_objeto`: saca el objeto de los campos crudos del evento ("datos"),
  que no cambian con el idioma de Windows.
- `umbral`: (n, minutos). Si hay n eventos o más dentro de esa ventana, el
  hallazgo sube a `gravedad_umbral` (p. ej. muchos inicios fallidos seguidos
  = posible ataque de fuerza bruta).
"""

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Callable, Optional

GRAVEDADES = ("alta", "media", "baja")


def dato(evento, posicion):
    """Campo crudo `posicion` del evento; "" si no existe o viene vacío ("-")."""
    datos = evento.get("datos") or []
    valor = datos[posicion].strip() if posicion < len(datos) else ""
    return "" if valor == "-" else valor


@dataclass(frozen=True)
class Regla:
    clave: str                 # identificador corto, p. ej. "apagado_inesperado"
    titulo: str                # texto que ve la persona
    ids: frozenset             # Event IDs que activan la regla
    fuentes: frozenset         # fuentes válidas, en minúsculas
    gravedad: str              # "alta", "media" o "baja"
    explicacion: str           # qué significa, en lenguaje sencillo
    recomendacion: str         # qué hacer
    logs: frozenset = frozenset({"System", "Application"})
    extraer: tuple = ()        # regex con un grupo: el "objeto" (app, servicio, disco...)
    condicion: Optional[Callable] = None        # evento -> bool
    obtener_objeto: Optional[Callable] = None   # evento -> str ("" = no se sabe)
    umbral: Optional[tuple] = None              # (n, minutos)
    gravedad_umbral: Optional[str] = None

    def coincide(self, evento):
        return (evento["event_id"] in self.ids
                and evento["fuente"].lower() in self.fuentes
                and evento["log"] in self.logs
                and (self.condicion is None or self.condicion(evento)))

    def objeto(self, evento):
        """Qué aplicación/servicio/cuenta causó el evento, si se puede saber."""
        if self.obtener_objeto is not None:
            obj = self.obtener_objeto(evento)
            if obj:
                return obj
        for patron in self.extraer:
            m = re.search(patron, evento["mensaje"], flags=re.IGNORECASE)
            if m:
                return m.group(1).strip().rstrip(".,")
        return None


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
    def rafagas(self):
        if not self.regla.umbral:
            return []
        n, minutos = self.regla.umbral
        return rafagas([e["fecha"] for e in self.eventos], n, minutos)

    @property
    def gravedad(self):
        """La de la regla, o `gravedad_umbral` si se superó el umbral."""
        if self.regla.gravedad_umbral and self.rafagas:
            return self.regla.gravedad_umbral
        return self.regla.gravedad


def evaluar(eventos, reglas):
    """Aplica las reglas y regresa los hallazgos, del más grave al menos grave.

    Dentro de la misma gravedad, primero los que pasaron más veces.
    """
    hallazgos = {}
    for evento in eventos:
        for regla in reglas:
            if regla.coincide(evento):
                hallazgos.setdefault(regla.clave, Hallazgo(regla)).eventos.append(evento)
                break  # un evento cuenta para una sola regla
    return sorted(
        hallazgos.values(),
        key=lambda h: (GRAVEDADES.index(h.gravedad), -h.cantidad),
    )
