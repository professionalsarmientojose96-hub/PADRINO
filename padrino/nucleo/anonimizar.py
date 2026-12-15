"""Anonimización común de eventos de Windows y Linux antes de exportarlos o compartirlos.

Reemplaza datos que identifican a la persona o al equipo por marcadores
consistentes: el mismo usuario siempre se vuelve USUARIO_1, el mismo equipo
EQUIPO_1, la misma IP IP_1, etc. Así el análisis sigue funcionando (se puede
contar "cuántas veces falló USUARIO_1") sin revelar quién es.

Qué se reemplaza:
  - El usuario actual y el nombre de este equipo, donde aparezcan (también en
    "usuario@equipo"), y el nombre de equipo de cada evento.
  - El nombre de usuario en rutas C:\\Users\\<nombre>\\... y /home/<nombre>/...
  - Nombres de cuenta y de estación en mensajes de seguridad de Windows
    ("Account Name:", "Nombre de cuenta:", "Workstation Name:", ...).
  - Usuarios en mensajes de Linux: sshd ("Failed password for pepe",
    "Invalid user pepe"), PAM ("for user pepe", "user=pepe") y sudo
    ("pepe : TTY=...", "USER=pepe").
  - Direcciones IPv4 e IPv6 (salvo 127.0.0.1, ::1 y similares) y MAC.
  - Correos electrónicos.
  - SIDs de usuarios (S-1-5-21-...).
  - El objeto de un hallazgo cuando es una cuenta (`objeto()`): "ana desde
    203.0.113.5", "ana (local)" o "ana" a secas en las reglas de CLAVES_CON_CUENTA.
    Sin esto, los reportes anonimizados ocultaban la IP pero no la cuenta.

Las cuentas del sistema (root, nobody...) se dejan visibles: son iguales en
todos los equipos y saber que alguien intentó entrar como root importa.

La copia anonimizada de un evento no lleva `datos` (campos crudos de Windows)
ni `campos` (UID, PID, arranque de Linux): no pasan por los patrones y pueden
traer usuarios, IPs y rutas tal cual.

Todos los patrones se aplican a los eventos de las dos plataformas: un mensaje
de Windows puede traer una ruta /home/... (WSL) y uno de Linux una C:\\Users\\...
(Samba). Ocultar de más es preferible a dejar un dato visible.

Es una protección razonable, no perfecta: revisa una exportación antes de
compartirla si contiene datos de un equipo que no es tuyo.

Une la anonimización de AWELA 4.0.0 (Windows) y la de AWELO 4.0.0 (Linux), que ya la extendía.
"""

import getpass
import ipaddress
import re
import socket

_IPS_GENERICAS = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}
_IPV6_GENERICAS = {ipaddress.ip_address("::1"), ipaddress.ip_address("::")}
_CARPETAS_COMUNES = {"public", "default", "all users", "default user", "defaultapppool"}
_CUENTAS_GENERICAS = {"-", "system", "sistema", "local service", "network service",
                      "servicio local", "servicio de red", "anonymous logon",
                      # Linux: cuentas del sistema, iguales en todos los equipos
                      "root", "nobody", "daemon", "unknown", "(unknown)"}

# Reglas cuyo objeto es una cuenta: "cuenta desde IP", "cuenta (local)" o solo "cuenta"
CLAVES_CON_CUENTA = frozenset({
    "inicio_fallido", "inicio_remoto", "inicio_root_remoto", "usuario_creado", "admin_agregado",
    "cuenta_bloqueada", "sudo_fallido", "cron_modificado", "su_root", "fuera_de_horario",
})
_RE_OBJETO_CUENTA = re.compile(r"^(?P<cuenta>.+?)(?P<resto> desde (?P<origen>\S+)| \(local\))?$")

_RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RE_CORREO = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_RE_SID = re.compile(r"\bS-1-5-21(?:-\d+){3,4}\b")
_RE_RUTA_USUARIO = re.compile(r"(?i)\b([a-z]:\\users\\)([^\\\s\"'<>|]+)")
_RE_CAMPO_CUENTA = re.compile(
    r"(?im)^(\s*(?:Account Name|Nombre de cuenta|Workstation Name|"
    r"Nombre de (?:la )?estaci[oó]n de trabajo|Account Domain|Dominio de cuenta)"
    r":[ \t]*)(\S.*?)[ \t]*$"
)
_RE_RUTA_HOME = re.compile(r"(/home/)([^/\s\"'<>|:;,]+)")
# Candidatos a IPv6; se validan con ipaddress, así "23:13:10" o una MAC no cuentan
_RE_IPV6 = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%\w+)?(?![\w:])")
_RE_MAC = re.compile(r"(?i)(?<![\w:])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![\w:])")
# Usuarios en mensajes de Linux: el grupo 1 se conserva y el grupo 2 es el usuario
_RES_USUARIO_LINUX = [
    re.compile(r"(\b(?:[Ii]nvalid|[Ii]llegal) user )(\S+)"),                    # sshd
    re.compile(r"(\b(?:Accepted|Failed) \S+ for (?:invalid user )?)(\S+)"),     # sshd
    re.compile(r"(\bfor user )([^\s(]+)"),                                      # PAM, systemd
    re.compile(r"(\br?user=)([^\s;]+)"),                                        # PAM
    re.compile(r"(\bnew user: name=)([^\s,]+)"),                                # useradd
    re.compile(r"(\bUSER=)([^\s;]+)"),                                          # sudo
    re.compile(r"(^\s*)([^\s:]+)(?= : (?:TTY|PWD)=|"
               r" : (?:\d+ incorrect password attempts? ; )?user NOT in sudoers)"),  # sudo
    re.compile(r"(\blogname=)([^\s;]+)"),                                       # PAM
    re.compile(r"(\bby )([^\s(]+)(?=\(uid=)"),                                  # PAM (su, login)
    re.compile(r"(\(to \S+\) )(\S+)(?= on )"),                                  # su
    re.compile(r"(\badd ')([^']+)"),                                            # usermod
    re.compile(r"(\buser )(\S+)(?= added by )"),                                # gpasswd
    re.compile(r"(\badded by )(\S+)"),                                          # gpasswd
    re.compile(r"(\()([^)\s]+)(?=\) (?:REPLACE|DELETE|BEGIN EDIT|END EDIT|LIST|RELOAD))"),  # cron
    re.compile(r"(\b(?:REPLACE|DELETE|BEGIN EDIT|END EDIT|LIST|RELOAD) \()([^)\s]+)"),     # cron
]
# Palabras que siguen a "for user" sin ser un usuario ("waiting for user session")
_NO_SON_USUARIOS = {"session", "sessions", "manager", "instance"}
# Contexto de un número de versión que parece IPv4
_RE_ANTES_DE_VERSION = re.compile(r"(?i)(?:\bversion|\bver\.?|\bv)\s*$")
_RE_DESPUES_DE_VERSION = re.compile(r"(?i)(?:-[a-z]|\\x2d)")
# Unidades de systemd con instancia (getty@tty1.service) parecen correos pero no lo son
_RE_UNIDAD_SYSTEMD = re.compile(
    r"\.(?:service|socket|timer|target|mount|automount|slice|scope|path|device|swap)$")
_RE_MARCADOR = re.compile(r"^(?:USUARIO|EQUIPO|IP|CORREO|SID|MAC)_\d+$")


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
            # Versiones de 4 partes: "version 2.6.1.0", "6.6.87.2-microsoft-standard"
            if _RE_ANTES_DE_VERSION.search(m.string[:m.start()]) \
                    or _RE_DESPUES_DE_VERSION.match(m.string[m.end():]):
                return valor
            return self.marcador("IP", valor)

        def usuario_linux(m):
            nombre = m.group(2)
            if nombre.lower() in _CUENTAS_GENERICAS or nombre.lower() in _NO_SON_USUARIOS \
                    or _RE_MARCADOR.match(nombre):
                return m.group(0)
            return m.group(1) + self.marcador("USUARIO", nombre)

        def ipv6(m):
            valor = m.group(0)
            try:
                direccion = ipaddress.ip_address(valor.split("%")[0])
            except ValueError:
                return valor  # una hora, una MAC u otro texto con ":"
            return valor if direccion in _IPV6_GENERICAS else self.marcador("IP", valor)

        texto = _RE_RUTA_USUARIO.sub(ruta, texto)
        texto = _RE_RUTA_HOME.sub(ruta, texto)
        texto = _RE_CAMPO_CUENTA.sub(campo_cuenta, texto)
        for patron in _RES_USUARIO_LINUX:
            texto = patron.sub(usuario_linux, texto)

        def correo(m):
            valor = m.group(0)
            return valor if _RE_UNIDAD_SYSTEMD.search(valor) else self.marcador("CORREO", valor)

        texto = _RE_CORREO.sub(correo, texto)
        texto = _RE_SID.sub(lambda m: self.marcador("SID", m.group(0)), texto)
        texto = _RE_MAC.sub(lambda m: self.marcador("MAC", m.group(0)), texto)
        texto = _RE_IPV6.sub(ipv6, texto)
        texto = _RE_IPV4.sub(ip, texto)

        # Al final, los nombres conocidos en cualquier parte del texto
        for tipo, nombres in (("USUARIO", self.usuarios), ("EQUIPO", self.equipos)):
            for nombre in sorted(nombres, key=len, reverse=True):
                patron = re.compile(rf"(?i)(?<![\w-]){re.escape(nombre)}(?![\w-])")
                texto = patron.sub(lambda _m, t=tipo, n=nombre: self.marcador(t, n), texto)
        return texto

    def cuenta(self, nombre):
        """Un nombre de cuenta suelto: las del sistema quedan visibles, las demás → USUARIO_n."""
        if nombre.lower() in _CUENTAS_GENERICAS or _RE_MARCADOR.match(nombre) \
                or _RE_SID.fullmatch(nombre):
            return self.texto(nombre)   # un SID se oculta como SID_n
        return self.marcador("USUARIO", nombre)

    def objeto(self, clave, objeto):
        """El objeto de un hallazgo de la regla `clave` (lo que el reporte lista con su conteo)."""
        if objeto and clave == "fuera_de_horario":
            # "Inicio remoto: ana desde 203.0.113.5": la etiqueta es fija; lo demás, una cuenta
            from padrino.nucleo.horario import ETIQUETAS
            etiqueta, separador, resto = objeto.partition(": ")
            if etiqueta in ETIQUETAS.values():
                return f"{etiqueta}: {self.objeto('inicio_remoto', resto)}" if separador else etiqueta
        if not objeto or clave not in CLAVES_CON_CUENTA:
            return self.texto(objeto)
        m = _RE_OBJETO_CUENTA.match(objeto)
        cuenta = self.cuenta(m["cuenta"])
        if m["origen"]:
            return f"{cuenta} desde {self.texto(m['origen'])}"
        return cuenta + (m["resto"] or "")

    def evento(self, evento):
        """Copia anonimizada de un evento (no modifica el original)."""
        copia = dict(evento)
        equipo = copia.get("equipo")
        if equipo and not _RE_MARCADOR.match(equipo):
            # Si el mensaje menciona el equipo del evento (p. ej. en los logs de
            # otro servidor), también se oculta ahí
            self.equipos.add(equipo)
            copia["equipo"] = self.marcador("EQUIPO", equipo)
        copia.pop("datos", None)    # campos crudos de Windows: no pasan por los patrones
        copia.pop("campos", None)   # UID, PID, arranque de Linux: no se comparten
        copia["mensaje"] = self.texto(copia.get("mensaje", ""))
        return copia


def anonimizar_eventos(eventos, anonimizador=None):
    """Anonimiza una lista de eventos con marcadores consistentes entre todos."""
    anonimizador = anonimizador or Anonimizador()
    return [anonimizador.evento(e) for e in eventos]
