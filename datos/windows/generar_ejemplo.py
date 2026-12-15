"""Genera datos/windows/eventos_ejemplo.json: eventos SINTÉTICOS (inventados) para la demo y los tests.

Ningún dato sale de un equipo real: usuarios, equipo, IPs (rangos de documentación
192.0.2.x, 198.51.100.x y 203.0.113.x) y mensajes están inventados. Cubre todas las
reglas de salud y de seguridad, más "ruido" normal para que las gráficas se vean reales.

Uso:
    python datos/windows/generar_ejemplo.py

Usa una semilla fija: el archivo sale idéntico cada vez.
"""

import json
import random
from datetime import datetime, timedelta
from pathlib import Path

SEMILLA = 2026
FIN = datetime(2026, 11, 30, 22, 0)   # último instante cubierto
DIAS = 30
EQUIPO = "EQUIPO-DEMO"
SALIDA = Path(__file__).with_name("eventos_ejemplo.json")

rnd = random.Random(SEMILLA)
eventos = []


def momento(dia=None, hora=None):
    """Fecha al azar dentro del periodo; con más actividad de día que de noche."""
    dia = rnd.randrange(DIAS) if dia is None else dia
    if hora is None:
        hora = rnd.choices(range(24), weights=[1, 1, 1, 1, 1, 1, 2, 4, 7, 9, 9, 8,
                                                6, 8, 9, 9, 8, 7, 6, 6, 5, 4, 3, 2])[0]
    base = FIN - timedelta(days=DIAS - 1 - dia)
    return base.replace(hour=hora, minute=rnd.randrange(60), second=rnd.randrange(60))


def agregar(fecha, log, nivel, fuente, event_id, mensaje, datos=(), campos=None):
    evento = {
        "fecha": fecha.isoformat(), "log": log, "nivel": nivel, "fuente": fuente,
        "event_id": event_id, "equipo": EQUIPO, "mensaje": mensaje, "datos": list(datos),
    }
    if campos:   # canales modernos (Defender): los datos también por nombre
        evento["campos"] = dict(campos)
    eventos.append(evento)


DEFENDER = "Microsoft-Windows-Windows Defender"


def defender(fecha, event_id, nivel, mensaje, amenaza=None, accion=None):
    """Evento del canal Defender/Operational. La amenaza va en "Threat Name" (posición 7)."""
    campos = {}
    if amenaza:
        campos = {"Product Name": "Antivirus de Microsoft Defender", "Product Version": "4.18.26080.4",
                  "Detection ID": "{00000000-0000-0000-0000-000000000001}",
                  "Detection Time": fecha.isoformat(), "Unused": "", "Unused2": "",
                  "Threat ID": "2147000001", "Threat Name": amenaza, "Severity Name": "Grave"}
        if accion:
            campos["Action Name"] = accion
    agregar(fecha, "Defender", nivel, DEFENDER, event_id, mensaje, list(campos.values()), campos)


def fallo_sesion(fecha, cuenta, ip):
    d = ["-"] * 21
    d[5], d[6], d[10], d[19] = cuenta, EQUIPO, "3" if ip != "127.0.0.1" else "2", ip
    agregar(fecha, "Security", "auditoria_fallo", "Microsoft-Windows-Security-Auditing", 4625,
            f"Error de inicio de sesión de una cuenta.\nNombre de cuenta: {cuenta}\n"
            f"Dirección de red de origen: {ip}", d)


def inicio_sesion(fecha, cuenta, tipo, ip="-"):
    d = ["-"] * 20
    d[5], d[6], d[8], d[18] = cuenta, EQUIPO, str(tipo), ip
    agregar(fecha, "Security", "auditoria_exito", "Microsoft-Windows-Security-Auditing", 4624,
            f"Se inició sesión correctamente en una cuenta.\nTipo de inicio de sesión: {tipo}\n"
            f"Nombre de cuenta: {cuenta}", d)


# ---------------------------------------------------------------- ruido normal
SERVICIOS_NORMALES = ["Windows Update", "Servicio de transferencia inteligente en segundo plano",
                      "Cola de impresión", "Windows Defender", "Instalador de módulos de Windows"]
for _ in range(700):
    servicio = rnd.choice(SERVICIOS_NORMALES)
    estado = rnd.choice(["en ejecución", "detenido"])
    agregar(momento(), "System", "info", "Service Control Manager", 7036,
            f"El servicio {servicio} entró en estado {estado}.")
for dia in range(DIAS):
    agregar(momento(dia, 8), "System", "info", "Microsoft-Windows-Kernel-General", 12,
            "El sistema operativo se inició.")
for _ in range(120):
    agregar(momento(), "System", "advertencia", "Microsoft-Windows-DistributedCOM", 10016,
            "La configuración de permisos específica de la aplicación no concede permiso "
            "de activación local para el servidor COM.")
for _ in range(60):
    agregar(momento(), "System", "error", "Microsoft-Windows-DistributedCOM", 10010,
            "El servidor no se registró con DCOM dentro del tiempo de espera requerido.")
for _ in range(400):
    agregar(momento(), "Application", "info", "Microsoft-Windows-Security-SPP", 16384,
            "Se programó correctamente el reinicio del servicio de protección de software.")
for _ in range(80):
    agregar(momento(), "Application", "advertencia", "Microsoft-Windows-User Profiles Service",
            1530, "Windows detectó que el archivo de registro sigue en uso por otras aplicaciones.")
for _ in range(500):
    inicio_sesion(momento(), "SISTEMA", 5)
for _ in range(90):
    inicio_sesion(momento(), "ana", 2)
for _ in range(40):
    inicio_sesion(momento(), "ana", 7)

# ---------------------------------------------------------------- salud
# Un pantallazo azul seguido de apagado inesperado
bsod = momento(21, 16)
agregar(bsod, "System", "error", "Microsoft-Windows-WER-SystemErrorReporting", 1001,
        "El equipo se reinició después de una comprobación de errores. La comprobación de "
        "errores fue: 0x000000ef (0xffffd38a5e6f2080, 0x0000000000000000).")
for dia in (4, 12, 21, 27):
    f = momento(dia, rnd.randrange(9, 22))
    agregar(f, "System", "info", "Microsoft-Windows-Kernel-Power", 41,
            "El sistema se reinició sin apagarse correctamente primero.")
    agregar(f + timedelta(minutes=1), "System", "error", "EventLog", 6008,
            f"El cierre del sistema anterior a las {f - timedelta(minutes=5):%H:%M:%S} "
            f"del {f:%d/%m/%Y} fue inesperado.")
agregar(momento(17), "System", "error", "Microsoft-Windows-WHEA-Logger", 17,
        "Se produjo un error de hardware corregido. Componente: PCI Express Root Port.")
for _ in range(3):
    agregar(momento(rnd.randrange(20, 30)), "System", "error", "Disk", 7,
            r"El dispositivo \Device\Harddisk1\DR1 tiene un bloque defectuoso.")
agregar(momento(28), "System", "error", "Disk", 11,
        r"El controlador detectó un error de controlador en \Device\Harddisk1\DR1.")
agregar(momento(23), "System", "advertencia", "Disk", 51,
        r"Se detectó un error en el dispositivo \Device\Harddisk1\DR1 durante una "
        r"operación de paginación.")
agregar(momento(29), "System", "error", "Ntfs", 55,
        "Se detectó una estructura dañada en el sistema de archivos del volumen D:.")
for _ in range(5):
    agregar(momento(), "System", "advertencia", "disk", 153,
            r"La operación de E/S en la dirección lógica 0x1a2b3c para el disco 1 "
            r"(PDO: \Device\Harddisk1\DR1) se reintentó.")
for _ in range(6):
    agregar(momento(), "System", "advertencia", "Display", 4101,
            "El controlador de pantalla nvlddmkm dejó de responder y se recuperó correctamente.")
for servicio, veces in (("Servicio de telemetría del fabricante", 5), ("Servicio de sincronización", 2)):
    for _ in range(veces):
        agregar(momento(), "System", "error", "Service Control Manager", 7031,
                f"El servicio {servicio} terminó inesperadamente. Esto se ha repetido 1 veces.")
for _ in range(14):
    agregar(momento(dia=None, hora=8), "System", "error", "Service Control Manager", 7000,
            "El servicio Actualizador de la app de ejemplo no pudo iniciarse debido al "
            "siguiente error: El sistema no puede encontrar el archivo especificado.")
for app, veces in (("editor_fotos.exe", 6), ("navegador.exe", 3), ("juego.exe", 1)):
    for _ in range(veces):
        agregar(momento(), "Application", "error", "Application Error", 1000,
                f"Nombre de la aplicación con errores: {app}, versión: 1.2.3.4, "
                f"marca de tiempo: 0x5f3e2a1b\nNombre del módulo con errores: ntdll.dll")
for _ in range(4):
    agregar(momento(), "Application", "error", "Application Hang", 1002,
            "El programa navegador.exe versión 120.0 dejó de interactuar con Windows y se cerró.")

# ---------------------------------------------------------------- seguridad
# Contraseña mal escrita de vez en cuando (normal)
for _ in range(6):
    fallo_sesion(momento(), "ana", "127.0.0.1")
# Ráfaga: alguien intenta adivinar contraseñas por red
inicio = momento(25, 3).replace(minute=12)
for i in range(18):
    cuenta = rnd.choice(["administrador", "admin", "ana", "soporte"])
    fallo_sesion(inicio + timedelta(seconds=25 * i), cuenta, "203.0.113.45")
agregar(inicio + timedelta(minutes=8), "Security", "auditoria_exito",
        "Microsoft-Windows-Security-Auditing", 4740,
        "Se bloqueó una cuenta de usuario.", ["ana", EQUIPO, "S-1-5-21-1000-2000-3000-1001"])
# Escritorio remoto
inicio_sesion(momento(26, 10), "soporte", 10, "198.51.100.23")
inicio_sesion(momento(28, 15), "soporte", 10, "198.51.100.23")
# Cuenta nueva que termina en Administradores
f = momento(26, 11)
agregar(f, "Security", "auditoria_exito", "Microsoft-Windows-Security-Auditing", 4720,
        "Se creó una cuenta de usuario.", ["soporte2", EQUIPO, "S-1-5-21-1000-2000-3000-1005"])
agregar(f + timedelta(minutes=2), "Security", "auditoria_exito",
        "Microsoft-Windows-Security-Auditing", 4732,
        "Se agregó un miembro a un grupo local con seguridad habilitada.",
        ["-", "S-1-5-21-1000-2000-3000-1005", "Administradores", "Builtin", "S-1-5-32-544"])
# Servicios instalados: uno normal y uno sospechoso
agregar(momento(9, 13), "System", "info", "Service Control Manager", 7045,
        "Se instaló un servicio en el sistema. Nombre del servicio: Servicio de actualización "
        "del navegador", ["Servicio de actualización del navegador",
                          r"C:\Program Files\Navegador\update.exe", "servicio en modo usuario",
                          "inicio automático", "LocalSystem"])
agregar(f + timedelta(minutes=6), "System", "info", "Service Control Manager", 7045,
        "Se instaló un servicio en el sistema. Nombre del servicio: WinSvcHelper",
        ["WinSvcHelper", r"C:\Users\Public\svc.exe", "servicio en modo usuario",
         "inicio automático", "LocalSystem"])
# Microsoft Defender: una amenaza de una memoria USB, en cuarentena; un programa no deseado
# que no pudo eliminar, y una actualización de firmas que falla dos veces (sin internet)
f_usb = momento(4, 12)
defender(f_usb, 1116, "advertencia", "Antivirus de Microsoft Defender detectó malware u otro "
         "software potencialmente no deseado.", "Trojan:Win32/Ejemplo.A")
defender(f_usb + timedelta(seconds=30), 1117, "info", "Antivirus de Microsoft Defender realizó una "
         "acción para proteger el sistema.", "Trojan:Win32/Ejemplo.A", "Cuarentena")
f_pua = momento(17, 16)
defender(f_pua, 1116, "advertencia", "Antivirus de Microsoft Defender detectó malware u otro "
         "software potencialmente no deseado.", "PUA:Win32/Ejemplo.B")
defender(f_pua + timedelta(seconds=20), 1118, "advertencia", "Antivirus de Microsoft Defender "
         "intentó realizar una acción y falló (error no crítico).", "PUA:Win32/Ejemplo.B", "Quitar")
for dia in (12, 13):
    defender(momento(dia, 8), 2001, "error", "Antivirus de Microsoft Defender detectó un error al "
             "intentar actualizar la inteligencia de seguridad.")
# El atacante del 26 se queda: tarea programada, intenta apagar el antivirus (lo bloquea la
# protección contra alteraciones), lo logra con la protección en tiempo real, cambia la
# auditoría y borra las copias de seguridad de Windows antes de cifrar
agregar(f + timedelta(minutes=8), "Security", "auditoria_exito", "Microsoft-Windows-Security-Auditing",
        4698, "Se creó una tarea programada.",
        ["S-1-5-21-1000-2000-3000-1005", "soporte2", EQUIPO, "0x3e7", r"\WinSvcHelperUpdate",
         r"<Task><Actions><Exec><Command>C:\Users\Public\svc.exe</Command></Exec></Actions></Task>"])
defender(f + timedelta(minutes=9), 5013, "info", "La protección contra alteraciones bloqueó un "
         "cambio en el Antivirus de Microsoft Defender.")
defender(f + timedelta(minutes=10), 5001, "advertencia", "La protección en tiempo real está "
         "deshabilitada.")
agregar(f + timedelta(minutes=11), "Security", "auditoria_exito", "Microsoft-Windows-Security-Auditing",
        4719, "Se cambió la directiva de auditoría del sistema.",
        ["S-1-5-21-1000-2000-3000-1005", "soporte2", EQUIPO, "0x3e7", "%%8277", "%%12290",
         "{0cce922b-69ae-11d9-bed3-505054503030}", "%%8448"])
for linea in ("vssadmin.exe Delete Shadows /All /Quiet", "bcdedit /set {default} recoveryenabled No"):
    programa = linea.split()[0]
    agregar(f + timedelta(minutes=12), "Security", "auditoria_exito",
            "Microsoft-Windows-Security-Auditing", 4688, "Se creó un nuevo proceso.",
            ["S-1-5-21-1000-2000-3000-1005", "soporte2", EQUIPO, "0x3e7", "0x1a2c",
             "C:\\Windows\\System32\\" + (programa if programa.endswith(".exe") else programa + ".exe"),
             "%%1936", "0x1f00", linea])
# Y alguien borra el log de seguridad
agregar(f + timedelta(minutes=15), "Security", "info", "Microsoft-Windows-Eventlog", 1102,
        "Se borró el registro de auditoría.")

# Copias de seguridad de Windows Server (R.8), a horas fijas para no mover el azar de lo anterior:
# el disco USB de respaldos se desconecta, una copia falla, otra deja archivos fuera; el atacante
# del 26 quita la copia programada y al día siguiente el catálogo sale dañado
BACKUP = "Microsoft-Windows-Backup"


def a_las(dia, hora, minuto=0):
    return (FIN - timedelta(days=DIAS - 1 - dia)).replace(hour=hora, minute=minuto, second=0)


def respaldo(fecha, event_id, nivel, mensaje, *datos):
    agregar(fecha, "Application", nivel, BACKUP, event_id, mensaje, datos)


inicio = a_las(19, 23)
respaldo(inicio + timedelta(minutes=1), 561, "error",
         f"Error de la operación de copia de seguridad iniciada a las '{inicio:%Y-%m-%dT%H:%M:%S}' porque "
         "no se encontró ninguna ubicación de almacenamiento de copia de seguridad.",
         f"{inicio:%Y-%m-%dT%H:%M:%S}")
inicio = a_las(20, 23)
respaldo(inicio + timedelta(minutes=42), 517, "error",
         f"Error en la operación de copia de seguridad iniciada a las '{inicio:%Y-%m-%dT%H:%M:%S}', código "
         "de error: '0x807800C5' (No se pudo preparar la ubicación de copia de seguridad).",
         f"{inicio:%Y-%m-%dT%H:%M:%S}", "0x807800C5", "No se pudo preparar la ubicación de copia de seguridad")
inicio = a_las(21, 23)
respaldo(inicio + timedelta(minutes=55), 547, "advertencia",
         f"La operación de copia de seguridad iniciada a las '{inicio:%Y-%m-%dT%H:%M:%S}' detectó errores "
         "para los volúmenes 'C:'.", f"{inicio:%Y-%m-%dT%H:%M:%S}", "C:")
respaldo(f + timedelta(minutes=13), 612, "info", "Se canceló la copia de seguridad programada.")
respaldo(a_las(27, 9, 5), 514, "critico", "El catálogo de copia de seguridad está dañado.")

eventos.sort(key=lambda e: e["fecha"], reverse=True)   # como el Visor: más reciente primero
# Un evento por línea: archivo compacto y diffs legibles en Git
lineas = ",\n".join(json.dumps(e, ensure_ascii=False) for e in eventos)
SALIDA.write_text(f"[\n{lineas}\n]\n", encoding="utf-8")
print(f"{len(eventos)} eventos sintéticos -> {SALIDA}")
