"""Anonimización de eventos antes de exportarlos o compartirlos.

Reemplaza datos que identifican a la persona o al equipo por marcadores
consistentes: el mismo usuario siempre se vuelve USUARIO_1, el mismo equipo
EQUIPO_1, la misma IP IP_1, etc. Así el análisis sigue funcionando (se puede
contar "cuántas veces falló USUARIO_1") sin revelar quién es.

Qué se reemplaza:
  - El usuario actual y el nombre de este equipo, donde aparezcan.
  - El nombre de usuario en rutas C:\\Users\\<nombre>\\...
  - Nombres de cuenta y de estación en mensajes de seguridad
    ("Account Name:", "Nombre de cuenta:", "Workstation Name:", ...).
  - Direcciones IPv4 (salvo 127.0.0.1, 0.0.0.0 y similares).
  - Correos electrónicos.
  - SIDs de usuarios (S-1-5-21-...).

Es una protección razonable, no perfecta: revisa una exportación antes de
compartirla si contiene datos de un equipo que no es tuyo.
"""

import getpass
import re
import socket

_IPS_GENERICAS = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}
_CARPETAS_COMUNES = {"public", "default", "all users", "default user", "defaultapppool"}
_CUENTAS_GENERICAS = {"-", "system", "sistema", "local service", "network service",
                      "servicio local", "servicio de red", "anonymous logon"}

_RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RE_CORREO = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_RE_SID = re.compile(r"\bS-1-5-21(?:-\d+){3,4}\b")
_RE_RUTA_USUARIO = re.compile(r"(?i)\b([a-z]:\\users\\)([^\\\s\"'<>|]+)")
_RE_CAMPO_CUENTA = re.compile(
    r"(?im)^(\s*(?:Account Name|Nombre de cuenta|Workstation Name|"
    r"Nombre de (?:la )?estaci[oó]n de trabajo|Account Domain|Dominio de cuenta)"
    r":[ \t]*)(\S.*?)[ \t]*$"
)
_RE_MARCADOR = re.compile(r"^(?:USUARIO|EQUIPO|IP|CORREO|SID)_\d+$")


class Anonimizador:
    """Reemplaza datos sensibles con marcadores consistentes."""

    def __init__(self, usuarios=None, equipos=None):
        self._mapas = {}
        self.usuarios = {u for u in (usuarios or [getpass.getuser()]) if u}
        self.equipos = {e for e in (equipos or [socket.gethostname()]) if e}

    def marcador(self, tipo, valor):
        """Mismo valor → mismo marcador (sin distinguir mayúsculas)."""
        mapa = self._mapas.setdefault(tipo, {})
        clave = valor.lower()
        if clave not in mapa:
            mapa[clave] = f"{tipo}_{len(mapa) + 1}"
        return mapa[clave]

    def texto(self, texto):
        """Anonimiza un texto libre (por ejemplo, el mensaje de un evento)."""
        if not texto:
            return texto

        def ruta(m):
            nombre = m.group(2)
            if nombre.lower() in _CARPETAS_COMUNES or _RE_MARCADOR.match(nombre):
                return m.group(0)
            return m.group(1) + self.marcador("USUARIO", nombre)

        def campo_cuenta(m):
            valor = m.group(2)
            if valor.lower() in _CUENTAS_GENERICAS or _RE_MARCADOR.match(valor):
                return m.group(0)
            # Las cuentas de equipo terminan en $ (EQUIPO$)
            tipo = "EQUIPO" if valor.endswith("$") or "estaci" in m.group(1).lower() \
                or "workstation" in m.group(1).lower() else "USUARIO"
            return m.group(1) + self.marcador(tipo, valor.rstrip("$"))

        def ip(m):
            valor = m.group(0)
            if valor in _IPS_GENERICAS or any(int(p) > 255 for p in valor.split(".")):
                return valor  # no es una IP real (p. ej. un número de versión)
            return self.marcador("IP", valor)

        texto = _RE_RUTA_USUARIO.sub(ruta, texto)
        texto = _RE_CAMPO_CUENTA.sub(campo_cuenta, texto)
        texto = _RE_CORREO.sub(lambda m: self.marcador("CORREO", m.group(0)), texto)
        texto = _RE_SID.sub(lambda m: self.marcador("SID", m.group(0)), texto)
        texto = _RE_IPV4.sub(ip, texto)

        # Al final, los nombres conocidos en cualquier parte del texto
        for tipo, nombres in (("USUARIO", self.usuarios), ("EQUIPO", self.equipos)):
            for nombre in sorted(nombres, key=len, reverse=True):
                patron = re.compile(rf"(?i)(?<![\w-]){re.escape(nombre)}(?![\w-])")
                texto = patron.sub(lambda _m, t=tipo, n=nombre: self.marcador(t, n), texto)
        return texto

    def evento(self, evento):
        """Copia anonimizada de un evento (no modifica el original)."""
        copia = dict(evento)
        if copia.get("equipo"):
            copia["equipo"] = self.marcador("EQUIPO", copia["equipo"])
        copia["mensaje"] = self.texto(copia.get("mensaje", ""))
        return copia


def anonimizar_eventos(eventos, anonimizador=None):
    """Anonimiza una lista de eventos con marcadores consistentes entre todos."""
    anonimizador = anonimizador or Anonimizador()
    return [anonimizador.evento(e) for e in eventos]
