"""Postura de un equipo Windows (tarea R.4).

Dos pasos, para poder probar la lógica sin Windows:

1. `recolectar()` junta los **hechos** del equipo: valores del registro (con winreg) y lo
   que solo da PowerShell (Defender, el Centro de seguridad, actualizaciones, cuentas
   locales) en **una sola** llamada. Todo se lee sin administrador, salvo la auditoría y
   el cifrado con WMI, que se agregan si el proceso es administrador.
2. `evaluar(hechos)` convierte los hechos en revisiones (padrino.nucleo.postura). Es pura.

Lo que no se puede leer queda en None, y la revisión sale "sin_revisar": nunca "bien".
Fuentes: los valores del registro y los GUID de auditpol se comprobaron en un Windows 10
22H2 real; los códigos de cada campo, en la documentación de Microsoft.
"""

import csv
import ctypes
import io
import json
import re
import subprocess
from datetime import date, datetime

from padrino.nucleo.postura import armar, programas_instalados, revisar_acceso_remoto, revision

# Subcategorías de auditpol que necesitan las reglas de PADRINO: (nombre, éxito, error)
AUDITORIA_NECESARIA = {
    "{0CCE9215-69AE-11D9-BED3-505054503030}": ("inicio de sesión", True, True),
    "{0CCE922B-69AE-11D9-BED3-505054503030}": ("creación de procesos", True, False),
    "{0CCE9235-69AE-11D9-BED3-505054503030}": ("administración de cuentas de usuario", True, False),
    "{0CCE9237-69AE-11D9-BED3-505054503030}": ("administración de grupos de seguridad", True, False),
    "{0CCE9227-69AE-11D9-BED3-505054503030}": ("otros eventos de acceso a objetos", True, False),
}
FIRMAS_DIAS = 7
ACTUALIZACION_DIAS = (45, 90)       # media desde 45 días, alta desde 90
SIN_USO_DIAS = 30
MAX_ADMINISTRADORES = 2

_HKLM = "HKLM"
_RUTA_VERSION = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
_FIREWALL_LOCAL = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{}Profile"
_FIREWALL_DIRECTIVA = r"SOFTWARE\Policies\Microsoft\WindowsFirewall\{}Profile"
# Perfil de PADRINO: (nombre en el registro local, en las directivas)
PERFILES = {"dominio": ("Domain", "Domain"), "privado": ("Standard", "Private"), "publico": ("Public", "Public")}
_TS_LOCAL = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
_TS_RDP = _TS_LOCAL + r"\WinStations\RDP-Tcp"
_TS_DIRECTIVA = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"

# Todo lo que solo da PowerShell, en una llamada y en JSON. Cada parte en su try: si una
# falla (p. ej. Windows Server sin Centro de seguridad) queda en null y lo demás sigue.
_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$r = @{}
try { $m = Get-MpComputerStatus
      $r.defender = @{ activo = [bool]$m.AntivirusEnabled; tiempo_real = [bool]$m.RealTimeProtectionEnabled
                       firmas_dias = [int]$m.AntivirusSignatureAge; alteraciones = [bool]$m.IsTamperProtected
                       modo = [string]$m.AMRunningMode } } catch { $r.defender = $null }
try { $r.antivirus = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct |
        ForEach-Object { @{ nombre = [string]$_.displayName; estado = [int]$_.productState } }) } catch { $r.antivirus = $null }
try { $v = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty('System.Volume.BitLockerProtection')
      $r.bitlocker_shell = if ($null -eq $v) { $null } else { [int]$v } } catch { $r.bitlocker_shell = $null }
try { $q = Get-CimInstance Win32_QuickFixEngineering | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
      $r.ultima_actualizacion = if ($q) { $q.InstalledOn.ToString('yyyy-MM-dd') } else { $null } } catch { $r.ultima_actualizacion = $null }
try { $r.administradores = @(Get-LocalGroupMember -SID S-1-5-32-544 | ForEach-Object { [string]$_.Name }) } catch { $r.administradores = $null }
try { $r.cuentas = @(Get-LocalUser | ForEach-Object { @{ nombre = [string]$_.Name; activa = [bool]$_.Enabled
        ultimo_inicio = if ($_.LastLogon) { $_.LastLogon.ToString('s') } else { $null } } }) } catch { $r.cuentas = $null }
if ($ADMIN) {
  try { $vol = Get-CimInstance -Namespace root/cimv2/security/microsoftvolumeencryption -ClassName Win32_EncryptableVolume |
          Where-Object DriveLetter -eq $env:SystemDrive | Select-Object -First 1
        $r.bitlocker_wmi = if ($vol) { [int]$vol.ProtectionStatus } else { $null } } catch { $r.bitlocker_wmi = $null }
  # /backup trae al final el valor como número (0-3), igual en cualquier idioma de Windows
  try { $f = Join-Path $env:TEMP ("padrino_auditoria_" + [guid]::NewGuid() + ".csv")
        auditpol /backup /file:$f | Out-Null
        # ReadAllText y no Get-Content: en PowerShell 5.1 este trae propiedades extra y
        # ConvertTo-Json lo vuelve un objeto en lugar de texto
        $r.auditpol = [IO.File]::ReadAllText($f); Remove-Item $f } catch { $r.auditpol = $null }
}
$r | ConvertTo-Json -Depth 4 -Compress
"""


def es_administrador():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


class Registro:
    """Lectura de valores de HKLM; None si la clave o el valor no existen."""

    def __init__(self):
        import winreg

        self._w = winreg

    def valor(self, ruta, nombre):
        try:
            with self._w.OpenKey(self._w.HKEY_LOCAL_MACHINE, ruta, 0,
                                 self._w.KEY_READ | self._w.KEY_WOW64_64KEY) as clave:
                return self._w.QueryValueEx(clave, nombre)[0]
        except OSError:
            return None

    def existe(self, ruta):
        try:
            with self._w.OpenKey(self._w.HKEY_LOCAL_MACHINE, ruta, 0,
                                 self._w.KEY_READ | self._w.KEY_WOW64_64KEY):
                return True
        except OSError:
            return False


def _powershell(admin):
    script = f"$ADMIN = ${'true' if admin else 'false'}\n" + _SCRIPT
    try:
        salida = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True, timeout=120, check=False)
        return json.loads(salida.stdout.decode("utf-8", errors="replace") or "{}")
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return {}


def _leer_inventario():
    from padrino.windows.inventario import leer

    return leer(incluir_ocultos=True)      # también lo que no sale en "Aplicaciones instaladas"


def recolectar(registro=None, powershell=None, admin=None, inventario=None):
    """Los hechos del equipo (ver evaluar). registro, powershell e inventario se pueden sustituir."""
    registro = registro or Registro()
    admin = es_administrador() if admin is None else admin
    ps = (powershell or _powershell)(admin)
    v = registro.valor

    def con_directiva(directiva, local, nombre):
        """Una directiva de grupo, si existe, manda sobre el valor local."""
        valor = v(directiva, nombre)
        return v(local, nombre) if valor is None else valor

    compilacion = str(v(_RUTA_VERSION, "CurrentBuild") or "")
    ubr = v(_RUTA_VERSION, "UBR")
    return {
        "admin": admin,
        "sistema": {
            "nombre": str(v(_RUTA_VERSION, "ProductName") or ""),
            "version": str(v(_RUTA_VERSION, "DisplayVersion") or v(_RUTA_VERSION, "ReleaseId") or ""),
            "compilacion": f"{compilacion}.{ubr}" if compilacion and ubr is not None else compilacion,
            "edicion": str(v(_RUTA_VERSION, "EditionID") or ""),
            "tipo": str(v(_RUTA_VERSION, "InstallationType") or ""),
        },
        "defender": ps.get("defender"),
        "antivirus": ps.get("antivirus"),
        "bitlocker_shell": ps.get("bitlocker_shell"),
        "bitlocker_wmi": ps.get("bitlocker_wmi"),
        "firewall": {perfil: con_directiva(_FIREWALL_DIRECTIVA.format(pol), _FIREWALL_LOCAL.format(loc),
                                           "EnableFirewall")
                     for perfil, (loc, pol) in PERFILES.items()},
        "rdp_denegado": con_directiva(_TS_DIRECTIVA, _TS_LOCAL, "fDenyTSConnections"),
        "rdp_nla": con_directiva(_TS_DIRECTIVA, _TS_RDP, "UserAuthentication"),
        "smb1_servidor": v(r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1"),
        "smb1_cliente": v(r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start"),
        "uac": v(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA"),
        "linea_comandos": v(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
                            "ProcessCreationIncludeCmdLine_Enabled"),
        "ultima_actualizacion": ps.get("ultima_actualizacion"),
        "administradores": ps.get("administradores"),
        "cuentas": ps.get("cuentas"),
        "auditoria": auditoria_de(ps.get("auditpol")) if admin else None,
        "programas": programas_instalados(inventario or _leer_inventario),
    }


# ---------------------------------------------------------------------------
# De la salida de auditpol a {guid: (éxito, error)}
# ---------------------------------------------------------------------------

_GUID = re.compile(r"^\{[0-9A-F-]{36}\}$", re.I)
# Solo para el formato /r, que trae el valor en texto y en el idioma de Windows
_EXITO = re.compile(r"success|acierto", re.I)       # "Success", "Aciertos"
_ERROR = re.compile(r"failure|error", re.I)         # "Failure", "Errores"


def auditoria_de(texto):
    """{GUID en mayúsculas: (éxito, error)} de la salida de auditpol, o None.

    Lee los dos CSV de auditpol; la columna del GUID se reconoce por su forma:
    - `/backup` (el que usa recolectar): la última columna, "Setting Value", es un número
      (0 nada, 1 aciertos, 2 errores, 3 los dos) que no cambia con el idioma.
    - `/get ... /r`: la columna siguiente al GUID trae el texto en el idioma de Windows
      ("Aciertos y errores", "Success and Failure"); se aceptan inglés y español.
    Comprobado con la salida real de un Windows 10 en español. Si no se reconoce, None
    (la revisión queda sin revisar).
    """
    if not texto or not isinstance(texto, str):
        return None
    resultado = {}
    for fila in csv.reader(io.StringIO(texto)):
        celdas = [c.strip() for c in fila]
        for i, celda in enumerate(celdas[:-1]):
            if _GUID.match(celda):
                ultima = celdas[-1]
                if ultima.isdigit() and len(celdas) >= i + 4:      # /backup
                    numero = int(ultima)
                    resultado[celda.upper()] = (bool(numero & 1), bool(numero & 2))
                else:                                               # /r
                    valor = celdas[i + 1]
                    resultado[celda.upper()] = (bool(_EXITO.search(valor)), bool(_ERROR.search(valor)))
                break
    return resultado or None


# ---------------------------------------------------------------------------
# De los hechos a las revisiones
# ---------------------------------------------------------------------------

def _antivirus_de_otra_marca(hechos):
    """[(nombre, activo, al_dia)] del Centro de seguridad, sin Microsoft Defender.

    productState: el bit 12 dice si está encendido y los bits 4-7 si sus firmas están al
    día (0 = al día).
    """
    productos = []
    for p in hechos.get("antivirus") or []:
        nombre, estado = str(p.get("nombre") or ""), int(p.get("estado") or 0)
        if "defender" not in nombre.lower():
            productos.append((nombre, bool((estado >> 12) & 1), ((estado >> 4) & 0xF) == 0))
    return productos


def _revisar_antivirus(hechos):
    d = hechos.get("defender")
    otros = _antivirus_de_otra_marca(hechos)
    otro_activo = next(((n, al_dia) for n, activo, al_dia in otros if activo), None)
    defender_activo = bool(d and d.get("activo") and d.get("tiempo_real")
                           and "passive" not in str(d.get("modo") or "").lower())
    revisiones = []
    if defender_activo:
        revisiones.append(revision("antivirus", "bien", "Microsoft Defender, con protección en tiempo real"))
        dias = d.get("firmas_dias")
        if dias is None:
            revisiones.append(revision("antivirus_firmas", "sin_revisar"))
        elif dias > FIRMAS_DIAS:
            revisiones.append(revision("antivirus_firmas", "riesgo", f"{dias} días sin actualizarse"))
        else:
            revisiones.append(revision("antivirus_firmas", "bien", f"actualizadas hace {dias} días"))
        revisiones.append(revision("antivirus_alteraciones", "bien" if d.get("alteraciones") else "riesgo",
                                   "activada" if d.get("alteraciones") else "desactivada"))
    elif otro_activo:
        nombre, al_dia = otro_activo
        revisiones.append(revision("antivirus", "bien", nombre))
        revisiones.append(revision("antivirus_firmas", "bien" if al_dia else "riesgo",
                                   f"{nombre}: " + ("al día" if al_dia else "desactualizado")))
    elif d is None and hechos.get("antivirus") is None:
        revisiones.append(revision("antivirus", "sin_revisar", "no se pudo consultar el antivirus"))
    else:
        detalle = ("Microsoft Defender sin protección en tiempo real" if d and d.get("activo")
                   else "ningún antivirus encendido")
        revisiones.append(revision("antivirus", "riesgo", detalle))
    return revisiones


def _revisar_cifrado(hechos):
    wmi = hechos.get("bitlocker_wmi")       # ProtectionStatus: 0 apagada, 1 encendida, 2 desconocida
    shell = hechos.get("bitlocker_shell")   # System.Volume.BitLockerProtection: 1 encendido, 2 apagado
    if wmi == 1 or (wmi is None and shell == 1):
        return revision("cifrado_disco", "bien", "BitLocker encendido en el disco del sistema")
    if wmi == 0 or (wmi is None and shell == 2):
        return revision("cifrado_disco", "riesgo", "BitLocker apagado en el disco del sistema")
    edicion = str((hechos.get("sistema") or {}).get("edicion") or "")
    if "core" in edicion.lower() or "home" in edicion.lower():
        return revision("cifrado_disco", "sin_revisar",
                        "Windows Home no trae BitLocker; revisa a mano si tiene Cifrado de dispositivo")
    return revision("cifrado_disco", "sin_revisar",
                    "no se pudo saber" + ("" if hechos.get("admin") else " sin administrador"))


def _revisar_firewall(hechos):
    perfiles = hechos.get("firewall") or {}
    apagados = [p for p, valor in perfiles.items() if valor == 0]
    if apagados:
        nombres = {"dominio": "dominio", "privado": "privado", "publico": "público"}
        return revision("firewall", "riesgo", "apagado en el perfil " + ", ".join(nombres[p] for p in apagados),
                        gravedad="alta" if "publico" in apagados else "media")
    if perfiles and all(valor == 1 for valor in perfiles.values()):
        return revision("firewall", "bien", "encendido en los tres perfiles")
    return revision("firewall", "sin_revisar")


def _revisar_rdp(hechos):
    denegado, nla = hechos.get("rdp_denegado"), hechos.get("rdp_nla")
    if denegado == 1:
        return revision("escritorio_remoto", "bien", "desactivado")
    if denegado == 0:
        if nla == 0:
            return revision("escritorio_remoto", "riesgo",
                            "activado y sin autenticación a nivel de red", gravedad="alta")
        return revision("escritorio_remoto", "riesgo", "activado (con autenticación a nivel de red)")
    return revision("escritorio_remoto", "sin_revisar")


def _revisar_smb1(hechos):
    servidor, cliente = hechos.get("smb1_servidor"), hechos.get("smb1_cliente")
    activos = []
    if servidor == 1:
        activos.append("servidor")
    if cliente is not None and cliente != 4:     # 4 = servicio deshabilitado
        activos.append("cliente")
    if activos:
        return revision("smb1", "riesgo", "activo como " + " y ".join(activos))
    return revision("smb1", "bien", "no instalado o desactivado")


def _revisar_uac(hechos):
    valor = hechos.get("uac")
    if valor == 0:
        return revision("uac", "riesgo", "apagado")
    return revision("uac", "bien", "encendido") if valor == 1 else revision("uac", "sin_revisar")


def _revisar_actualizaciones(hechos, hoy):
    texto = hechos.get("ultima_actualizacion")
    if not texto:
        return revision("actualizaciones", "sin_revisar", "Windows no registra la fecha de instalación")
    dias = (hoy - date.fromisoformat(texto[:10])).days
    detalle = f"la última se instaló el {texto[:10]} (hace {dias} días)"
    media, alta = ACTUALIZACION_DIAS
    if dias >= alta:
        return revision("actualizaciones", "riesgo", detalle, gravedad="alta")
    if dias >= media:
        return revision("actualizaciones", "riesgo", detalle)
    return revision("actualizaciones", "bien", detalle)


def _revisar_administradores(hechos):
    admins = hechos.get("administradores")
    if admins is None:
        return revision("administradores", "sin_revisar")
    # Las cuentas locales deshabilitadas (como la "Administrador" integrada) no cuentan; las de
    # dominio o de Microsoft no están en la lista local y se cuentan como activas
    deshabilitadas = {str(c.get("nombre", "")).lower() for c in hechos.get("cuentas") or []
                      if not c.get("activa")}
    nombres = sorted({str(a).split("\\")[-1] for a in admins})
    activos = [n for n in nombres if n.lower() not in deshabilitadas]
    detalle = (f"{len(activos)} activo{'s' if len(activos) > 1 else ''}: " + ", ".join(activos)
               if activos else "ninguno activo")
    if len(activos) < len(nombres):
        detalle += f" ({len(nombres) - len(activos)} deshabilitado{'s' if len(nombres) - len(activos) > 1 else ''})"
    if len(activos) > MAX_ADMINISTRADORES:
        return revision("administradores", "riesgo", detalle)
    return revision("administradores", "bien", detalle)


def _revisar_cuentas(hechos, hoy):
    cuentas = hechos.get("cuentas")
    if cuentas is None:
        return revision("cuentas_sin_uso", "sin_revisar")
    activas = [c for c in cuentas if c.get("activa")]
    con_fecha = [c for c in activas if c.get("ultimo_inicio")]
    viejas = sorted((c["nombre"], c["ultimo_inicio"][:10]) for c in con_fecha
                    if (hoy - datetime.fromisoformat(c["ultimo_inicio"]).date()).days > SIN_USO_DIAS)
    if viejas:
        return revision("cuentas_sin_uso", "riesgo", ", ".join(f"{n} (último inicio: {f})" for n, f in viejas))
    if activas and not con_fecha:
        # Las cuentas Microsoft no guardan el último inicio en la cuenta local
        return revision("cuentas_sin_uso", "sin_revisar", "Windows no guarda el último inicio de estas cuentas")
    return revision("cuentas_sin_uso", "bien", f"{len(activas)} cuentas activas, todas usadas en los "
                                                f"últimos {SIN_USO_DIAS} días")


def _revisar_auditoria(hechos):
    if not hechos.get("admin"):
        return revision("auditoria", "sin_revisar", "se revisa como administrador")
    auditoria = hechos.get("auditoria")
    if not auditoria:
        return revision("auditoria", "sin_revisar", "no se pudo leer la salida de auditpol")
    faltan = []
    for guid, (nombre, exito, error) in AUDITORIA_NECESARIA.items():
        tiene_exito, tiene_error = auditoria.get(guid, (False, False))
        if (exito and not tiene_exito) or (error and not tiene_error):
            faltan.append(nombre)
    if hechos.get("linea_comandos") != 1:
        faltan.append("línea de comandos en la creación de procesos")
    if faltan:
        return revision("auditoria", "riesgo", "falta: " + ", ".join(faltan))
    return revision("auditoria", "bien", "lo que necesita PADRINO está activado")


def nombre_del_sistema(sistema):
    """Windows 11 sigue diciendo 'Windows 10' en ProductName: se corrige por la compilación."""
    nombre = sistema.get("nombre") or ""
    compilacion = str(sistema.get("compilacion") or "").split(".")[0]
    if nombre.startswith("Windows 10") and compilacion.isdigit() and int(compilacion) >= 22000:
        nombre = "Windows 11" + nombre[len("Windows 10"):]
    return nombre


def evaluar(hechos, hoy=None):
    """La postura (padrino.nucleo.postura) a partir de los hechos de recolectar()."""
    hoy = hoy or date.today()
    sistema = dict(hechos.get("sistema") or {})
    sistema["nombre"] = nombre_del_sistema(sistema)
    revisiones = [
        *_revisar_antivirus(hechos),
        _revisar_cifrado(hechos),
        _revisar_firewall(hechos),
        _revisar_rdp(hechos),
        _revisar_smb1(hechos),
        _revisar_uac(hechos),
        _revisar_actualizaciones(hechos, hoy),
        _revisar_administradores(hechos),
        _revisar_cuentas(hechos, hoy),
        _revisar_auditoria(hechos),
        revisar_acceso_remoto(hechos.get("programas"), "windows"),
    ]
    return armar(sistema, revisiones)


def leer():
    """La postura de este equipo."""
    return evaluar(recolectar())
