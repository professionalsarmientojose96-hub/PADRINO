"""Actividad fuera del horario de la empresa (tarea R.7).

Con `--horario "L-V 8-19"`, los inicios de sesión remotos, las cuentas creadas y las
cuentas agregadas a administradores que pasaron fuera de ese horario se juntan en un
hallazgo más: `fuera_de_horario`. Los hallazgos originales no cambian: es una segunda
mirada a los mismos eventos, no una regla que se los quite.

El horario:
- Días: letras L M X J V S D (X = miércoles), en rango (`L-V`, `V-L`) o en lista
  (`L,M,X,J,V`). Sin días, de lunes a viernes.
- Horas: `8-19` o `8:30-18:30`. El fin no cuenta (19:00 ya es fuera). Un horario que
  cruza la medianoche (`16-2`) se admite: la madrugada es del día en que empezó el turno.

Se compara la hora del evento tal como quedó registrada (hora local del equipo), que es
la que ve la persona en el Visor de eventos o en journalctl.
"""

import re
from dataclasses import dataclass, field
from datetime import time, timedelta

from .catalogo import entrada, verificar
from .reglas import GRAVEDADES, Regla, evaluar

CLAVE = "fuera_de_horario"
DIAS = "LMXJVSD"                    # weekday(): 0 = lunes ... 6 = domingo
NOMBRES_DIAS = ("lunes", "martes", "miércoles", "jueves", "viernes", "sábado", "domingo")

# Qué se revisa y cómo se nombra cada cosa en el objeto del hallazgo ("Inicio remoto: ana")
ETIQUETAS = {
    "inicio_remoto": "Inicio remoto",
    "inicio_root_remoto": "Inicio remoto como root",
    "usuario_creado": "Usuario creado",
    "admin_agregado": "Agregado a administradores",
}

_RE_HORAS = re.compile(r"^(\d{1,2})(?::(\d{2}))?-(\d{1,2})(?::(\d{2}))?$")
_RE_DIAS = re.compile(rf"^[{DIAS}](?:-[{DIAS}])?(?:,[{DIAS}](?:-[{DIAS}])?)*$")


class HorarioInvalido(ValueError):
    """El texto de --horario no se entiende."""


@dataclass(frozen=True)
class Horario:
    dias: frozenset          # números de weekday()
    inicio: time
    fin: time                # 00:00 = medianoche (fin del día)
    texto: str = field(default="", compare=False)

    def dentro(self, fecha):
        """True si `fecha` (datetime) cae dentro del horario."""
        hora = fecha.time()
        if self.inicio < self.fin:
            return fecha.weekday() in self.dias and self.inicio <= hora < self.fin
        # Cruza la medianoche (o termina a las 24:00, que es fin = 00:00)
        if hora >= self.inicio:
            return fecha.weekday() in self.dias
        return hora < self.fin and (fecha - timedelta(days=1)).weekday() in self.dias


def _hora(h, m, texto, es_fin=False):
    h, m = int(h), int(m or 0)
    if es_fin and h == 24 and m == 0:
        return time(0)                    # medianoche: fin del día
    if not (0 <= h <= 23 and 0 <= m <= 59):
        raise HorarioInvalido(f"hora inválida en {texto!r}")
    return time(h, m)


def _dias(texto):
    if not _RE_DIAS.match(texto):
        raise HorarioInvalido(f"días inválidos: {texto!r} (usa L M X J V S D, p. ej. L-V o L,M,X)")
    dias = set()
    for parte in texto.split(","):
        a, _, b = parte.partition("-")
        i, j = DIAS.index(a), DIAS.index(b or a)
        while True:                       # V-L da la vuelta por el fin de semana
            dias.add(i)
            if i == j:
                break
            i = (i + 1) % 7
    return frozenset(dias)


def parsear(texto):
    """Horario de un texto como "L-V 8-19", "8:30-18:30" o "L-S 9-14". Lanza HorarioInvalido."""
    partes = (texto or "").upper().split()
    horas = [p for p in partes if p[:1].isdigit()]
    dias = [p for p in partes if not p[:1].isdigit()]
    if len(horas) != 1 or len(dias) > 1:
        raise HorarioInvalido(f"horario inválido: {texto!r} (ejemplo: --horario \"L-V 8-19\")")
    m = _RE_HORAS.match(horas[0])
    if not m:
        raise HorarioInvalido(f"horas inválidas: {horas[0]!r} (ejemplo: 8-19 o 8:30-18:30)")
    inicio, fin = _hora(m[1], m[2], texto), _hora(m[3], m[4], texto, es_fin=True)
    if inicio == fin and int(m[3]) != 24:  # 0-24 sí: todo el día, solo cuentan los días
        raise HorarioInvalido(f"el horario {texto!r} empieza y termina a la misma hora")
    elegidos = _dias(dias[0]) if dias else frozenset(range(5))
    return Horario(elegidos, inicio, fin, describir_texto(elegidos, inicio, fin))


def describir_texto(dias, inicio, fin):
    """"de lunes a viernes, 08:00 a 19:00" (para la explicación del hallazgo)."""
    orden = sorted(dias)
    if len(orden) == 7:
        nombres = "todos los días"
    else:
        # Un rango seguido, aunque dé la vuelta por el domingo: "de viernes a lunes"
        seguidos = [i for i in orden if (i - 1) % 7 not in dias]
        if len(orden) > 2 and len(seguidos) == 1:
            primero = seguidos[0]
            nombres = f"de {NOMBRES_DIAS[primero]} a {NOMBRES_DIAS[(primero + len(orden) - 1) % 7]}"
        else:
            nombres = ", ".join(NOMBRES_DIAS[d] for d in orden)
    return f"{nombres}, {inicio:%H:%M} a {'24:00' if fin == time(0) else f'{fin:%H:%M}'}"


def regla_fuera_de_horario(horario, reglas, plataforma):
    """La regla del hallazgo `fuera_de_horario` para estas reglas de seguridad.

    Un evento cuenta si la primera regla de `reglas` que lo reconoce (la misma que le
    tocaría en `evaluar`) es una de ETIQUETAS y pasó fuera del horario.
    """
    reglas = tuple(reglas)

    def origen(evento):
        regla = next((r for r in reglas if r.coincide(evento)), None)
        return regla if regla is not None and regla.clave in ETIQUETAS else None

    def condicion(evento):
        return not horario.dentro(evento["fecha"]) and origen(evento) is not None

    def objeto(evento):
        regla = origen(evento)
        detalle = regla.objeto(evento)
        return f"{ETIQUETAS[regla.clave]}: {detalle}" if detalle else ETIQUETAS[regla.clave]

    e = entrada(CLAVE)
    regla = Regla(
        clave=CLAVE, titulo=e.titulo, gravedad=e.gravedad(plataforma),
        explicacion=(f"Pasó fuera del horario que indicaste ({horario.texto}). Un inicio de "
                     "sesión remoto, una cuenta nueva o un administrador nuevo a deshoras es lo que "
                     "se ve cuando alguien entra sin permiso: a esa hora nadie está mirando."),
        recomendacion=("Confirma con la persona de cada cuenta que fue ella y a qué hora trabajó. Si "
                       "nadie lo reconoce: cambia la contraseña de esa cuenta, revisa qué se hizo "
                       "con ella y quita los accesos que no se usen."),
        plataformas=frozenset({plataforma}),
        condicion=condicion, obtener_objeto=objeto,
    )
    verificar(regla, plataforma, "seguridad")
    return regla


def con_fuera_de_horario(hallazgos, eventos, reglas, horario, plataforma):
    """Los hallazgos de seguridad más el de `fuera_de_horario` (si hubo), en el orden de evaluar."""
    if horario is None:
        return list(hallazgos)
    extra = evaluar(eventos, (regla_fuera_de_horario(horario, reglas, plataforma),))
    return sorted([*hallazgos, *extra], key=lambda h: (GRAVEDADES.index(h.gravedad), -h.cantidad))



def opcion(texto):
    """Para argparse (`type=opcion`): el error sale con el mensaje en español."""
    import argparse

    try:
        return parsear(texto)
    except HorarioInvalido as e:
        raise argparse.ArgumentTypeError(str(e)) from None


AYUDA = ("Solo para 'seguridad', 'reporte' y 'analizar'. Horario de la empresa, p. ej. \"L-V 8-19\" "
         "o \"L-S 8:30-18:30\" (días L M X J V S D; sin días, de lunes a viernes). Junta en un "
         "hallazgo los inicios remotos, cuentas creadas y administradores agregados fuera de él.")
