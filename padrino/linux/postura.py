"""Postura de un equipo Linux (tarea R.5).

Igual que en Windows, dos pasos para probar la lógica sin Linux:

1. `recolectar()` junta los **hechos** leyendo archivos y corriendo comandos de solo
   lectura. Casi todo funciona sin root; lo que lo necesita (las reglas de nftables, la
   configuración efectiva de SSH con `sshd -T`) se agrega si el proceso es root.
2. `evaluar(hechos)` los convierte en revisiones (padrino.nucleo.postura). Es pura.

Lo que no se puede comprobar queda en None y la revisión sale "sin_revisar". En WSL el
firewall y el cifrado son los de Windows: también quedan sin revisar.
"""

import glob as _glob
import os
import re
import shutil
import subprocess
from datetime import date, datetime

from padrino.nucleo.postura import armar, programas_instalados, revisar_acceso_remoto, revision

ACTUALIZACION_DIAS = (30, 90)     # media desde 30 días, alta desde 90 (un servidor se actualiza más)
SIN_USO_DIAS = 30
MAX_ADMINISTRADORES = 2
GRUPOS_ADMIN = ("sudo", "wheel", "admin")
_SHELLS_SIN_ENTRADA = ("nologin", "false", "sync", "shutdown", "halt")


class Sistema:
    """Acceso de solo lectura al sistema. Las pruebas usan uno falso con la misma interfaz."""

    def leer(self, ruta):
        try:
            with open(ruta, encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    def existe(self, ruta):
        return os.path.exists(ruta)

    def buscar(self, patron):
        return sorted(_glob.glob(patron))

    def mtime(self, ruta):
        try:
            return os.path.getmtime(ruta)
        except OSError:
            return None

    def comando(self, *args):
        """(código de salida, salida) o None si el programa no existe o no responde."""
        if shutil.which(args[0]) is None:
            return None
        try:
            r = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace",
                               timeout=60, check=False, env={**os.environ, "LC_ALL": "C"})
            return r.returncode, r.stdout
        except (OSError, subprocess.TimeoutExpired):
            return None

    def es_root(self):
        return hasattr(os, "geteuid") and os.geteuid() == 0


# ---------------------------------------------------------------------------
# Lectores de archivos de configuración (puros)
# ---------------------------------------------------------------------------

def os_release(texto):
    """{CLAVE: valor} de /etc/os-release, sin comillas."""
    datos = {}
    for linea in (texto or "").splitlines():
        if "=" in linea and not linea.lstrip().startswith("#"):
            clave, valor = linea.split("=", 1)
            datos[clave.strip()] = valor.strip().strip('"').strip("'")
    return datos


_APT_DESATENDIDO = re.compile(r'APT::Periodic::Unattended-Upgrade\s+"(\d+)"')


def apt_desatendido(textos):
    """El valor de APT::Periodic::Unattended-Upgrade en los archivos de apt.conf.d, en el orden
    en que apt los lee (alfabético): el último gana. None si ninguno lo define."""
    valor = None
    for texto in textos:
        for encontrado in _APT_DESATENDIDO.findall(texto or ""):
            valor = int(encontrado)
    return valor


def sshd_opciones(sistema, ruta="/etc/ssh/sshd_config", _visto=None):
    """{opción en minúsculas: valor} como lo entiende sshd: **gana el primer valor**, los
    Include se leen en su lugar y lo que va después de un Match ya no es global.
    None si el archivo principal no se puede leer."""
    visto = _visto if _visto is not None else set()
    texto = sistema.leer(ruta)
    if texto is None:
        return None
    opciones = {}
    for linea in texto.splitlines():
        partes = linea.split("#", 1)[0].split(None, 1)
        if len(partes) < 2:
            continue
        clave, valor = partes[0].lower(), partes[1].strip()
        if clave == "match":
            break
        if clave == "include":
            for patron in valor.split():
                patron = patron if patron.startswith("/") else os.path.join("/etc/ssh", patron)
                for incluido in sistema.buscar(patron):
                    if incluido not in visto:
                        visto.add(incluido)
                        for k, v in (sshd_opciones(sistema, incluido, visto) or {}).items():
                            opciones.setdefault(k, v)
            continue
        opciones.setdefault(clave, valor.split()[0].lower())
    return opciones


def sshd_t(salida):
    """{opción: valor} de `sshd -T` (la configuración efectiva, como root)."""
    opciones = {}
    for linea in (salida or "").splitlines():
        partes = linea.split(None, 1)
        if len(partes) == 2:
            opciones.setdefault(partes[0].lower(), partes[1].strip().lower())
    return opciones


def miembros_admin(texto_group):
    """Cuentas en los grupos de administración (sudo, wheel, admin), sin repetir."""
    miembros = set()
    for linea in (texto_group or "").splitlines():
        partes = linea.split(":")
        if len(partes) >= 4 and partes[0] in GRUPOS_ADMIN:
            miembros.update(m for m in partes[3].split(",") if m.strip())
    return sorted(miembros)


def cuentas_humanas(texto_passwd):
    """Cuentas de personas: UID de 1000 a 59999 y un shell con el que se puede entrar."""
    cuentas = []
    for linea in (texto_passwd or "").splitlines():
        partes = linea.split(":")
        if len(partes) >= 7 and partes[2].isdigit() and 1000 <= int(partes[2]) < 60000:
            if not partes[6].strip().endswith(_SHELLS_SIN_ENTRADA):
                cuentas.append(partes[0])
    return cuentas


def ultimo_inicio(salida_lastlog):
    """La fecha de `LC_ALL=C lastlog -u CUENTA`: ISO, "" si nunca entró, None si no se entiende."""
    lineas = [l for l in (salida_lastlog or "").splitlines() if l.strip()]
    if len(lineas) < 2:
        return None
    ultima = lineas[-1]
    if "**Never logged in**" in ultima:
        return ""
    m = re.search(r"\w{3} (\w{3})\s+(\d+) (\d\d:\d\d:\d\d) [+-]\d{4} (\d{4})\s*$", ultima)
    if not m:
        return None
    return datetime.strptime(" ".join(m.groups()), "%b %d %H:%M:%S %Y").isoformat()


# ---------------------------------------------------------------------------
# Recolección
# ---------------------------------------------------------------------------

def _gestor(s):
    if s.existe("/var/lib/dpkg/status"):
        return "dpkg"
    if s.comando("rpm", "--version"):
        return "rpm"
    return None


def _leer_inventario():
    from padrino.linux.inventario import leer

    return leer()


def recolectar(sistema=None, inventario=None):
    s = sistema or Sistema()
    root = s.es_root()
    release = os_release(s.leer("/etc/os-release"))
    version_kernel = (s.leer("/proc/version") or "")
    wsl = "microsoft" in version_kernel.lower()
    uname = s.comando("uname", "-r")
    gestor = _gestor(s)

    hechos = {
        "root": root, "wsl": wsl, "gestor": gestor,
        "sistema": {"nombre": release.get("NAME", "Linux"), "version": release.get("VERSION_ID", ""),
                    "compilacion": uname[1].strip() if uname else "",
                    "edicion": release.get("ID", ""), "tipo": "WSL" if wsl else release.get("VARIANT_ID", "")},
    }

    # Firewall: ufw (su archivo se lee sin root), firewalld (systemctl), nftables (solo root)
    ufw = s.leer("/etc/ufw/ufw.conf")
    firewalld = s.comando("systemctl", "is-active", "firewalld")
    nft = s.comando("nft", "list", "ruleset") if root else None
    hechos["firewall"] = {
        "ufw": None if ufw is None else bool(re.search(r"^\s*ENABLED\s*=\s*yes", ufw, re.M | re.I)),
        "firewalld": None if firewalld is None else firewalld[1].strip() == "active",
        "nft_filtra": None if nft is None or nft[0] != 0 else bool(re.search(r"\b(drop|reject)\b", nft[1])),
    }

    # Actualizaciones
    if gestor == "dpkg":
        listas = s.buscar("/var/lib/dpkg/info/*.list")
        fechas = [m for m in (s.mtime(r) for r in listas) if m]
        hechos["ultima_actualizacion"] = (datetime.fromtimestamp(max(fechas)).date().isoformat()
                                          if fechas else None)
        conf = [s.leer(r) for r in s.buscar("/etc/apt/apt.conf.d/*")]
        instalado = s.comando("dpkg-query", "-W", "-f=${Status}", "unattended-upgrades")
        hechos["automaticas"] = {"paquete": bool(instalado and "install ok installed" in instalado[1]),
                                 "activado": apt_desatendido(conf)}
        hechos["reinicio_pendiente"] = s.existe("/var/run/reboot-required")
    elif gestor == "rpm":
        r = s.comando("rpm", "-qa", "--qf", "%{INSTALLTIME}\n")
        epocas = [int(x) for x in (r[1].split() if r else []) if x.isdigit()]
        hechos["ultima_actualizacion"] = (datetime.fromtimestamp(max(epocas)).date().isoformat()
                                          if epocas else None)
        timers = [s.comando("systemctl", "is-enabled", t)
                  for t in ("dnf-automatic-install.timer", "dnf-automatic.timer", "dnf5-automatic.timer")]
        hechos["automaticas"] = {"paquete": any(timers), "activado":
                                 int(any(t and t[1].strip() == "enabled" for t in timers))}
        reinicio = s.comando("needs-restarting", "-r")
        hechos["reinicio_pendiente"] = None if reinicio is None else reinicio[0] == 1
    else:
        hechos.update(ultima_actualizacion=None, automaticas=None, reinicio_pendiente=None)

    # SSH: solo si hay servidor instalado
    hay_ssh = s.existe("/etc/ssh/sshd_config")
    hechos["ssh"] = None
    if hay_ssh:
        efectiva = s.comando("sshd", "-T") if root else None
        hechos["ssh"] = (sshd_t(efectiva[1]) if efectiva and efectiva[0] == 0 else sshd_opciones(s))
    hechos["ssh_instalado"] = hay_ssh

    # Administradores y cuentas
    group, passwd = s.leer("/etc/group"), s.leer("/etc/passwd")
    hechos["administradores"] = None if group is None else miembros_admin(group)
    if passwd is None or s.comando("lastlog", "-h") is None:
        hechos["cuentas"] = None
    else:
        hechos["cuentas"] = []
        for cuenta in cuentas_humanas(passwd):
            r = s.comando("lastlog", "-u", cuenta)
            hechos["cuentas"].append({"nombre": cuenta, "activa": True,
                                      "ultimo_inicio": ultimo_inicio(r[1]) if r else None})

    # Cifrado: ¿la raíz está sobre un dispositivo "crypt" (LUKS)?
    hechos["cifrado"] = None
    if not wsl:
        origen = s.comando("findmnt", "-n", "-o", "SOURCE", "/")
        if origen and origen[0] == 0 and origen[1].strip().startswith("/dev/"):
            tipos = s.comando("lsblk", "-s", "-n", "-o", "TYPE", origen[1].strip().split("[")[0])
            if tipos and tipos[0] == 0:
                hechos["cifrado"] = "crypt" in tipos[1].split()

    hechos["programas"] = programas_instalados(inventario or _leer_inventario)
    return hechos


# ---------------------------------------------------------------------------
# Evaluación (pura)
# ---------------------------------------------------------------------------

def _r(clave, estado, detalle="", gravedad=None):
    return revision(clave, estado, detalle, gravedad, plataforma="linux")


def _revisar_firewall(h):
    if h.get("wsl"):
        return _r("firewall", "sin_revisar", "WSL: lo protege el firewall de Windows")
    f = h.get("firewall") or {}
    activos = [n for n, clave in (("ufw", "ufw"), ("firewalld", "firewalld")) if f.get(clave)]
    if activos or f.get("nft_filtra"):
        return _r("firewall", "bien", ", ".join(activos) or "reglas de nftables que bloquean")
    if f.get("nft_filtra") is False:
        return _r("firewall", "riesgo", "ni ufw ni firewalld, y nftables no bloquea nada", gravedad="media")
    return _r("firewall", "sin_revisar", "sin ufw ni firewalld; las reglas de nftables se revisan como root")


def _revisar_actualizaciones(h, hoy):
    texto = h.get("ultima_actualizacion")
    if not texto:
        return _r("actualizaciones", "sin_revisar")
    dias = (hoy - date.fromisoformat(texto)).days
    detalle = f"el último paquete se instaló o actualizó el {texto} (hace {dias} días)"
    media, alta = ACTUALIZACION_DIAS
    if dias >= alta:
        return _r("actualizaciones", "riesgo", detalle, gravedad="alta")
    if dias >= media:
        return _r("actualizaciones", "riesgo", detalle)
    return _r("actualizaciones", "bien", detalle)


def _revisar_automaticas(h):
    a = h.get("automaticas")
    if a is None:
        return _r("actualizaciones_automaticas", "sin_revisar")
    if a.get("paquete") and a.get("activado") == 1:
        return _r("actualizaciones_automaticas", "bien", "activadas")
    return _r("actualizaciones_automaticas", "riesgo",
              "desactivadas" if a.get("paquete") else "no está instalado el paquete que las hace")


def _revisar_reinicio(h):
    pendiente = h.get("reinicio_pendiente")
    if pendiente is None:
        return _r("reinicio_pendiente", "sin_revisar")
    return _r("reinicio_pendiente", "riesgo" if pendiente else "bien",
              "una actualización pide reiniciar" if pendiente else "ninguno")


def _revisar_ssh(h):
    if not h.get("ssh_instalado"):
        return [_r("ssh_root", "bien", "no hay servidor SSH instalado")]
    o = h.get("ssh")
    if o is None:
        return [_r("ssh_root", "sin_revisar", "no se pudo leer sshd_config"),
                _r("ssh_contrasenas", "sin_revisar", "no se pudo leer sshd_config")]
    raiz = o.get("permitrootlogin", "prohibit-password")      # valor por omisión desde OpenSSH 7.0
    claves = o.get("passwordauthentication", "yes")           # por omisión, sí
    return [
        _r("ssh_root", "riesgo" if raiz == "yes" else "bien", f"PermitRootLogin {raiz}"),
        _r("ssh_contrasenas", "riesgo" if claves == "yes" else "bien", f"PasswordAuthentication {claves}"),
    ]


def _revisar_administradores(h):
    admins = h.get("administradores")
    if admins is None:
        return _r("administradores", "sin_revisar")
    detalle = f"{len(admins)} en sudo/wheel: " + ", ".join(admins) if admins else "nadie en sudo ni wheel"
    return _r("administradores", "riesgo" if len(admins) > MAX_ADMINISTRADORES else "bien", detalle)


def _revisar_cuentas(h, hoy):
    cuentas = h.get("cuentas")
    if cuentas is None:
        return _r("cuentas_sin_uso", "sin_revisar", "no está lastlog en este sistema")
    viejas, nunca = [], []
    for c in cuentas:
        inicio = c.get("ultimo_inicio")
        if inicio == "":
            nunca.append(c["nombre"])
        elif inicio and (hoy - datetime.fromisoformat(inicio).date()).days > SIN_USO_DIAS:
            viejas.append(f"{c['nombre']} (último inicio: {inicio[:10]})")
    if viejas:
        return _r("cuentas_sin_uso", "riesgo", ", ".join(viejas))
    if cuentas and len(nunca) == len(cuentas):
        # En WSL y en escritorios se entra sin pasar por login: sin fechas no se puede saber
        return _r("cuentas_sin_uso", "sin_revisar", "lastlog no tiene el último inicio de ninguna cuenta")
    n = len(cuentas)
    detalle = f"{n} cuenta{'s' if n != 1 else ''} de personas, usadas en los últimos {SIN_USO_DIAS} días"
    if nunca:
        detalle += f"; sin registro de inicio: {', '.join(nunca)}"
    return _r("cuentas_sin_uso", "bien", detalle)


def _revisar_cifrado(h):
    if h.get("wsl"):
        return _r("cifrado_disco", "sin_revisar", "WSL: depende del cifrado del disco de Windows")
    cifrado = h.get("cifrado")
    if cifrado is None:
        return _r("cifrado_disco", "sin_revisar")
    return _r("cifrado_disco", "bien" if cifrado else "riesgo",
              "la raíz está sobre LUKS" if cifrado else "la raíz no está cifrada")


def evaluar(hechos, hoy=None):
    hoy = hoy or date.today()
    revisiones = [
        _revisar_firewall(hechos),
        _revisar_actualizaciones(hechos, hoy),
        _revisar_automaticas(hechos),
        _revisar_reinicio(hechos),
        *_revisar_ssh(hechos),
        _revisar_administradores(hechos),
        _revisar_cuentas(hechos, hoy),
        _revisar_cifrado(hechos),
        revisar_acceso_remoto(hechos.get("programas"), "linux"),
    ]
    return armar(hechos.get("sistema"), revisiones)


def leer():
    return evaluar(recolectar())
