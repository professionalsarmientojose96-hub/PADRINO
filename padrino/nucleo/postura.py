"""Postura del equipo (tareas R.4, R.5, R.6 y R.8): su estado de seguridad hoy, no lo que pasó.

    padrino postura                       las revisiones en pantalla
    padrino postura --respaldo RUTA       y qué tan reciente es el último respaldo
    padrino postura --salida postura.json y en un archivo
    padrino analizar --postura            y dentro del análisis del equipo

Los registros de eventos dicen qué pasó; la postura dice cómo está el equipo ahora:
¿el antivirus está encendido?, ¿el disco está cifrado?, ¿cuándo se actualizó? Cada
plataforma recolecta sus datos (padrino.windows.postura, padrino.linux.postura) y aquí
está lo común: el catálogo de revisiones, su forma y cómo se muestran.

Cada revisión termina en uno de tres estados:
- "riesgo": algo que corregir, con su gravedad (alta, media o baja);
- "bien": se revisó y está como debe;
- "sin_revisar": no se pudo comprobar (falta administrador, el dato no existe en esta
  versión del sistema...). **Nunca** se da por bueno lo que no se pudo revisar.
"""

import json
import os
import re
import textwrap
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

ESTADOS = ("riesgo", "sin_revisar", "bien")
GRAVEDADES = ("alta", "media", "baja")
CAMPOS_REVISION = ("clave", "titulo", "estado", "gravedad", "detalle", "explicacion", "recomendacion")
CAMPOS_SISTEMA = ("nombre", "version", "compilacion", "edicion", "tipo")


@dataclass(frozen=True)
class Revision:
    titulo: str
    gravedad: str          # la de un riesgo, salvo que la revisión diga otra
    explicacion: str       # por qué importa, en lenguaje sencillo
    recomendacion: str     # qué hacer si está en riesgo (en Windows, o en las dos)
    recomendacion_linux: str = ""   # si en Linux se hace distinto


CATALOGO = {
    # --- Windows ---
    "antivirus": Revision(
        "Antivirus activo", "alta",
        "Sin un antivirus encendido, cualquier archivo de un correo o una memoria USB se ejecuta "
        "sin que nadie lo revise.",
        "Enciende Microsoft Defender en Seguridad de Windows > Protección contra virus y amenazas, "
        "o confirma que el antivirus de otra marca está activo y con licencia vigente."),
    "antivirus_firmas": Revision(
        "Firmas del antivirus al día", "media",
        "Las firmas le dicen al antivirus qué buscar. Con más de una semana sin actualizarse no "
        "reconoce las amenazas nuevas.",
        "En Seguridad de Windows pulsa 'Buscar actualizaciones'. Si no se actualiza, revisa la "
        "conexión a internet y Windows Update."),
    "antivirus_alteraciones": Revision(
        "Protección contra alteraciones", "baja",
        "Impide que un programa o un atacante apague Microsoft Defender. Es de lo primero que "
        "intenta un ransomware.",
        "Actívala en Seguridad de Windows > Protección contra virus y amenazas > Administrar la "
        "configuración > Protección contra alteraciones."),
    "cifrado_disco": Revision(
        "Disco del sistema cifrado", "media",
        "Si roban o pierden el equipo, un disco sin cifrar se lee conectándolo a otra computadora: "
        "documentos, contraseñas guardadas y correos.",
        "Activa BitLocker (Windows Pro o superior) o el Cifrado de dispositivo (Configuración > "
        "Privacidad y seguridad), y guarda la clave de recuperación fuera del equipo.",
        "El cifrado de disco (LUKS) se elige al instalar: en una laptop o un servidor con datos de "
        "clientes, planea reinstalar con el disco cifrado o cifra al menos la partición de datos."),
    "firewall": Revision(
        "Firewall encendido", "alta",
        "El firewall bloquea las conexiones que llegan desde la red. Apagado, cualquier servicio "
        "del equipo queda expuesto, sobre todo en redes públicas.",
        "Enciéndelo en Seguridad de Windows > Firewall y protección de red, en los tres perfiles.",
        "Activa ufw (antes permite SSH: 'sudo ufw allow OpenSSH', luego 'sudo ufw enable') o "
        "firewalld, y deja abiertos solo los puertos que usa el equipo."),
    "escritorio_remoto": Revision(
        "Escritorio remoto cerrado o protegido", "media",
        "El Escritorio remoto (RDP) es la entrada más usada por los ransomware en PyMEs, sobre "
        "todo si se publica a internet.",
        "Si no se usa, desactívalo (Configuración > Sistema > Escritorio remoto). Si se usa, solo "
        "por VPN, con autenticación a nivel de red y contraseñas largas."),
    "smb1": Revision(
        "SMBv1 desactivado", "alta",
        "SMBv1 es el protocolo antiguo para compartir archivos que usó WannaCry. Windows ya no lo "
        "trae por defecto.",
        "Desactívalo: 'Activar o desactivar las características de Windows' > Compatibilidad con "
        "el protocolo para compartir archivos SMB 1.0/CIFS."),
    "uac": Revision(
        "Control de cuentas de usuario (UAC)", "alta",
        "Con UAC apagado, todo programa que se abre con una cuenta de administrador tiene control "
        "total del equipo, sin preguntar.",
        "Vuelve a activarlo en 'Cambiar configuración de Control de cuentas de usuario' y reinicia."),
    "actualizaciones": Revision(
        "Actualizaciones recientes", "media",
        "Las actualizaciones corrigen fallas que los atacantes ya conocen. Un equipo que no se "
        "actualiza en meses queda expuesto a ataques automáticos.",
        "Abre Windows Update e instala lo pendiente. Si falla, anota el código de error y revisa "
        "el espacio en disco.",
        "Corre 'sudo apt update && sudo apt upgrade' (o 'sudo dnf upgrade') y revisa por qué no se "
        "está actualizando solo."),
    "administradores": Revision(
        "Pocos administradores", "media",
        "Cada cuenta de administrador puede apagar el antivirus o instalar cualquier cosa. Entre "
        "más haya, más puertas para un atacante.",
        "Deja como administradores solo las cuentas de soporte; el trabajo diario se hace con una "
        "cuenta estándar.",
        "Deja en el grupo sudo (o wheel) solo las cuentas de soporte: 'sudo gpasswd -d CUENTA sudo'."),
    "cuentas_sin_uso": Revision(
        "Cuentas sin usarse", "media",
        "Una cuenta activa que nadie usa (un exempleado, un técnico de hace meses) sigue sirviendo "
        "para entrar, y nadie nota si alguien la usa.",
        "Desactiva las cuentas que nadie reconoce o que ya no se usan; bórralas cuando confirmes "
        "que no hace falta nada de su perfil.",
        "Bloquea las cuentas que ya no se usan con 'sudo usermod -L CUENTA' y quítales sus llaves "
        "de SSH (~/.ssh/authorized_keys)."),
    "auditoria": Revision(
        "Auditoría de seguridad activada", "media",
        "Sin auditoría, Windows no registra inicios de sesión, cuentas nuevas ni programas "
        "ejecutados, y PADRINO no puede ver un ataque.",
        "Como administrador, activa con auditpol (o con directivas): inicio de sesión (correcto y "
        "error), creación de procesos con línea de comandos, administración de cuentas y de "
        "grupos, y otros eventos de acceso a objetos."),
    # --- Las dos plataformas ---
    "respaldo": Revision(
        "Respaldo reciente", "alta",
        "Si un ransomware cifra los archivos, se rompe el disco o alguien borra algo por error, el "
        "respaldo es lo único que lo regresa. Un respaldo que dejó de correr hace semanas no se nota "
        "hasta el día en que se necesita.",
        "Revisa la tarea o el programa de respaldos: que siga programado, que termine sin errores y que "
        "el disco o el NAS estén conectados. Una vez al mes recupera un archivo de prueba para "
        "comprobar que el respaldo sirve, y guarda una copia fuera de la oficina o desconectada."),
    "acceso_remoto": Revision(
        "Programas de acceso remoto conocidos", "media",
        "Programas como AnyDesk o TeamViewer dejan que otra persona controle el equipo por "
        "internet. Son útiles para el soporte técnico, pero también son la herramienta de los "
        "fraudes de 'soporte': alguien llama diciendo ser del banco, de Microsoft o del proveedor y "
        "pide instalarlo para 'ayudar'.",
        "Pregunta a quien te da soporte si reconoce cada programa de la lista y desinstala los que "
        "nadie use. En los que se queden, pon contraseña larga al acceso desatendido (o "
        "desactívalo) y verificación en dos pasos en la cuenta. Nunca instales uno porque te lo "
        "pidió alguien por teléfono, correo o WhatsApp."),
    # --- Linux ---
    "actualizaciones_automaticas": Revision(
        "Actualizaciones de seguridad automáticas", "baja",
        "Sin actualizaciones automáticas, las correcciones de seguridad esperan a que alguien se "
        "acuerde de instalarlas.",
        "",
        "En Debian y Ubuntu: 'sudo apt install unattended-upgrades' y 'sudo dpkg-reconfigure "
        "unattended-upgrades'. En Fedora y RHEL: instala dnf-automatic y activa "
        "'dnf-automatic-install.timer'."),
    "reinicio_pendiente": Revision(
        "Sin reinicio pendiente", "baja",
        "Algunas actualizaciones (el kernel, bibliotecas del sistema) no protegen hasta reiniciar.",
        "",
        "Programa un reinicio en un horario sin uso; antes revisa qué servicios deben volver a "
        "arrancar solos."),
    "ssh_root": Revision(
        "SSH sin entrada directa como root", "alta",
        "Con SSH aceptando root con contraseña, un atacante solo tiene que adivinar una contraseña "
        "para tener el equipo completo; los robots de internet lo intentan todo el día.",
        "",
        "En /etc/ssh/sshd_config pon 'PermitRootLogin no' (o 'prohibit-password'), entra con una "
        "cuenta normal y sudo, y reinicia SSH ('sudo systemctl restart ssh')."),
    "ssh_contrasenas": Revision(
        "SSH con llaves en lugar de contraseñas", "media",
        "Con contraseñas, SSH se puede atacar por fuerza bruta desde cualquier lugar; con llaves, "
        "no hay nada que adivinar.",
        "",
        "Crea llaves para cada persona ('ssh-keygen', 'ssh-copy-id'), comprueba que entras con "
        "ellas y luego pon 'PasswordAuthentication no' en /etc/ssh/sshd_config."),
}

_ORDEN = {("riesgo", g): i for i, g in enumerate(GRAVEDADES)}

# Programas de acceso remoto (tarea R.6): (producto, patrón sobre "nombre editor" del inventario,
# en minúsculas). Solo lo que deja **entrar** al equipo: los visores que únicamente conectan
# hacia afuera (VNC Viewer, el cliente de Escritorio remoto) no cuentan. LogMeIn Hamachi es una
# VPN, no control remoto. Los patrones siguen el nombre de cada producto; si uno no aparece en un
# inventario real, revisar primero con qué nombre se instaló.
ACCESO_REMOTO = tuple((producto, re.compile(patron)) for producto, patron in (
    ("AnyDesk", r"\banydesk\b"),
    ("TeamViewer", r"\bteamviewer\b"),
    ("RustDesk", r"\brustdesk\b"),
    ("UltraViewer", r"\bultraviewer\b"),
    ("ScreenConnect", r"\bscreenconnect\b|connectwise control"),
    ("Splashtop", r"\bsplashtop\b"),
    ("LogMeIn", r"^(?!.*\bhamachi\b).*\blogmein\b"),      # el editor de Hamachi también dice LogMeIn
    ("GoTo Resolve", r"\bgoto resolve\b"),
    ("Chrome Remote Desktop", r"chrome remote desktop|\bchrome-remote-desktop\b"),
    ("VNC", r"\b(?:tightvnc|ultravnc|x11vnc)\b|\b(?:real)?vnc server\b|\bvnc-server\b|\btigervnc-\S*server\b"),
    ("Ammyy Admin", r"\bammyy\b"),
    ("AeroAdmin", r"\baeroadmin\b"),
    ("Supremo", r"\bsupremo\b.*\bnanosystems\b"),
    ("Zoho Assist", r"\bzoho assist\b"),
    ("RemotePC", r"\bremotepc\b"),
    ("DWService", r"\bdwagent\b|\bdwservice\b"),
    ("HopToDesk", r"\bhoptodesk\b"),
    ("xrdp", r"^xrdp\b"),
))


def programas_instalados(leer_inventario):
    """Los programas del inventario ({nombre, version, editor}) o None si no se pudo leer."""
    from padrino.nucleo.inventario import InventarioNoDisponible

    try:
        resultado = leer_inventario()
    except (InventarioNoDisponible, OSError):
        return None
    return None if resultado is None else resultado["programas"]


def acceso_remoto(programas):
    """[(producto, programa)] de los programas del inventario que dan acceso remoto, en orden."""
    encontrados = []
    for prog in programas or []:
        texto = f"{prog.get('nombre', '')} {prog.get('editor', '')}".casefold()
        producto = next((nombre for nombre, patron in ACCESO_REMOTO if patron.search(texto)), None)
        if producto:
            encontrados.append((producto, prog))
    return sorted(encontrados, key=lambda e: (e[0].casefold(), e[1].get("nombre", "").casefold()))


def revisar_acceso_remoto(programas, plataforma):
    """La revisión `acceso_remoto` a partir de los programas del inventario (None = no se leyó)."""
    if programas is None:
        return revision("acceso_remoto", "sin_revisar", "no se pudo leer el software instalado",
                        plataforma=plataforma)
    encontrados = acceso_remoto(programas)
    if not encontrados:
        return revision("acceso_remoto", "bien",
                        f"ninguno de los {len(ACCESO_REMOTO)} que se buscan", plataforma=plataforma)
    detalle = ", ".join(f"{p['nombre']} {p.get('version', '')}".strip()
                        + (" (oculto en Aplicaciones instaladas)" if p.get("oculto") else "")
                        for _, p in encontrados)
    return revision("acceso_remoto", "riesgo", detalle + ": confirma quién los usa", plataforma=plataforma)


# --- Respaldo (R.8) --------------------------------------------------------------
# Con un respaldo diario, un fin de semana sin respaldo (viernes noche a lunes) no es alarma
RESPALDO_DIAS_BIEN = 3
RESPALDO_DIAS_ALTA = 7
RESPALDO_MAX_ARCHIVOS = 200_000      # un NAS por red puede tener millones: no se recorre entero


def fecha_de_archivo(info):
    """Cuándo llegó el archivo a la carpeta: la más nueva entre modificación y creación.

    Muchos programas de respaldo copian conservando la fecha de modificación del original; la de
    creación (Windows) o la de cambio (Linux) es la de la copia.
    """
    return max(info.st_mtime, info.st_ctime, getattr(info, "st_birthtime", 0) or 0)


def recorrer_respaldo(ruta):
    """Las fechas (timestamp) de los archivos bajo `ruta`, sin seguir enlaces.

    Lanza FileNotFoundError o NotADirectoryError si la carpeta no está, PermissionError si no se
    puede abrir. Una subcarpeta que no se puede leer se salta.
    """
    with os.scandir(ruta):        # si no está, no es carpeta o no hay permiso, lanza aquí
        pass
    pendientes = [ruta]
    while pendientes:
        try:
            entradas = list(os.scandir(pendientes.pop()))
        except OSError:
            continue
        for entrada in entradas:
            try:
                if entrada.is_dir(follow_symlinks=False):
                    pendientes.append(entrada.path)
                elif entrada.is_file(follow_symlinks=False):
                    yield fecha_de_archivo(entrada.stat(follow_symlinks=False))
            except OSError:
                continue


def _hace(edad):
    horas = int(edad.total_seconds() // 3600)
    if horas == 0:
        return "menos de 1 hora"
    if horas < 48:
        return f"{horas} hora{'' if horas == 1 else 's'}"
    return f"{edad.days} días"


def revisar_respaldo(ruta, plataforma, ahora=None, recorrer=recorrer_respaldo):
    """La revisión `respaldo`: qué tan reciente es el archivo más nuevo de la carpeta de respaldos.

    El detalle no lleva la ruta (puede traer el nombre del servidor o de la persona).
    """
    def r(estado, detalle, gravedad=None):
        return revision("respaldo", estado, detalle, gravedad, plataforma)

    if not ruta:
        return r("sin_revisar", "indica la carpeta de respaldos con --respaldo RUTA (un NAS, un disco USB)")
    ahora = ahora or datetime.now()
    limite_futuro = (ahora + timedelta(days=1)).timestamp()
    revisados = futuros = 0
    mas_reciente = None
    try:
        for fecha in recorrer(ruta):
            revisados += 1
            if fecha > limite_futuro:
                futuros += 1
            elif mas_reciente is None or fecha > mas_reciente:
                mas_reciente = fecha
            if revisados >= RESPALDO_MAX_ARCHIVOS:
                break
    except (FileNotFoundError, NotADirectoryError):
        return r("riesgo", "no se encontró la carpeta de respaldos: ¿está conectado el disco o el NAS?")
    except PermissionError:
        return r("sin_revisar", "sin permiso para leer la carpeta de respaldos")
    except OSError as e:
        return r("sin_revisar", f"no se pudo leer la carpeta de respaldos ({e.strerror or 'error'})")

    completo = revisados < RESPALDO_MAX_ARCHIVOS
    nota = f"; {futuros} con fecha en el futuro, no se contaron (revisa el reloj)" if futuros else ""
    if mas_reciente is None:
        if not revisados:
            return r("riesgo", "la carpeta de respaldos está vacía")
        return r("sin_revisar", f"ningún archivo tiene una fecha válida{nota}")
    fecha = datetime.fromtimestamp(mas_reciente)
    edad = max(ahora - fecha, timedelta(0))
    detalle = (f"el archivo más reciente es del {fecha:%Y-%m-%d %H:%M} (hace {_hace(edad)}), "
               f"de {revisados:,} archivo{'' if revisados == 1 else 's'}{'' if completo else ' revisados'}{nota}")
    if edad <= timedelta(days=RESPALDO_DIAS_BIEN):
        return r("bien", detalle)
    if not completo:          # el más nuevo puede estar en lo que no se recorrió
        return r("sin_revisar", detalle + f"; la carpeta tiene más de {RESPALDO_MAX_ARCHIVOS:,}: "
                                          "indica la subcarpeta donde caen los respaldos nuevos")
    if edad <= timedelta(days=RESPALDO_DIAS_ALTA):
        return r("riesgo", detalle, "media")
    return r("riesgo", detalle)


def con_respaldo(postura, args, plataforma):
    """La postura con la revisión `respaldo` (la de --respaldo RUTA, o sin revisar si no se dio)."""
    revisiones = [x for x in postura["revisiones"] if x["clave"] != "respaldo"]
    revisiones.append(revisar_respaldo(getattr(args, "respaldo", None), plataforma))
    return armar(postura["sistema"], revisiones)


def revision(clave, estado, detalle="", gravedad=None, plataforma="windows"):
    """Una revisión con la forma del protocolo; textos y gravedad salen del catálogo."""
    if estado not in ESTADOS:
        raise ValueError(f"estado desconocido: {estado!r}")
    r = CATALOGO[clave]
    recomendacion = (r.recomendacion_linux or r.recomendacion) if plataforma == "linux" else r.recomendacion
    if not recomendacion:
        raise ValueError(f"{clave}: el catálogo no tiene recomendación para {plataforma}")
    return {"clave": clave, "titulo": r.titulo, "estado": estado,
            "gravedad": (gravedad or r.gravedad) if estado == "riesgo" else None,
            "detalle": detalle, "explicacion": r.explicacion, "recomendacion": recomendacion}


def armar(sistema, revisiones):
    """La postura: el sistema y las revisiones, primero los riesgos (de mayor a menor), luego
    lo que no se pudo revisar y al final lo que está bien."""
    def orden(r):
        if r["estado"] == "riesgo":
            return (_ORDEN[("riesgo", r["gravedad"])], r["clave"])
        return (len(GRAVEDADES) + ESTADOS.index(r["estado"]), r["clave"])

    sistema = {c: str((sistema or {}).get(c) or "") for c in CAMPOS_SISTEMA}
    return {"sistema": sistema, "revisiones": sorted(revisiones, key=orden)}


def riesgos(postura):
    """{gravedad: cuántas revisiones en riesgo}."""
    return {g: sum(1 for r in postura["revisiones"] if r["estado"] == "riesgo" and r["gravedad"] == g)
            for g in GRAVEDADES}


def validar(postura):
    """Regresa la postura si tiene la forma de docs/protocolo.md; si no, ValueError."""
    if not isinstance(postura, dict) or not isinstance(postura.get("sistema"), dict):
        raise ValueError("postura: falta sistema")
    if sorted(postura["sistema"]) != sorted(CAMPOS_SISTEMA):
        raise ValueError(f"postura: sistema debe tener {', '.join(CAMPOS_SISTEMA)}")
    revisiones = postura.get("revisiones")
    if not isinstance(revisiones, list):
        raise ValueError("postura: revisiones debe ser una lista")
    for i, r in enumerate(revisiones):
        if not isinstance(r, dict) or sorted(r) != sorted(CAMPOS_REVISION):
            raise ValueError(f"postura: la revisión {i} debe tener {', '.join(CAMPOS_REVISION)}")
        if r["estado"] not in ESTADOS:
            raise ValueError(f"postura: la revisión {i} ({r['clave']}) tiene un estado inválido")
        if (r["estado"] == "riesgo") != (r["gravedad"] in GRAVEDADES):
            raise ValueError(f"postura: la revisión {i} ({r['clave']}): solo un riesgo lleva gravedad")
    return postura


_MARCA = {"riesgo": "!", "sin_revisar": "?", "bien": "ok"}


def en_texto(postura, con_explicacion=True):
    s = postura["sistema"]
    n = riesgos(postura)
    lineas = [f"Postura del equipo · {s['nombre']} {s['version']} (compilación {s['compilacion']})".rstrip(),
              f"  Riesgos: {n['alta']} de gravedad alta, {n['media']} media, {n['baja']} baja"]
    sin_revisar = sum(1 for r in postura["revisiones"] if r["estado"] == "sin_revisar")
    if sin_revisar:
        lineas[-1] += f" · {sin_revisar} sin revisar"
    lineas.append("")
    for r in postura["revisiones"]:
        etiqueta = r["gravedad"].upper() if r["estado"] == "riesgo" else _MARCA[r["estado"]]
        lineas.append(f"[{etiqueta:^5}] {r['titulo']}" + (f": {r['detalle']}" if r["detalle"] else ""))
        if con_explicacion and r["estado"] == "riesgo":
            for texto in (r["explicacion"], f"Qué hacer: {r['recomendacion']}"):
                lineas.extend(textwrap.wrap(texto, width=100, initial_indent=" " * 8,
                                            subsequent_indent=" " * 8))
    if any(r["estado"] == "sin_revisar" for r in postura["revisiones"]):
        lineas.append("\n'?' = no se pudo comprobar: no cuenta como bien.")
    return "\n".join(lineas)


def guardar(postura, salida, plataforma):
    from padrino import __version__

    ruta = Path(salida)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    documento = {"formato": "padrino-postura", "version_formato": 1, "padrino": __version__,
                 "generado": datetime.now().isoformat(timespec="seconds"), "plataforma": plataforma,
                 **postura}
    ruta.write_text(json.dumps(documento, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return ruta


AVISO_ARCHIVO = ("La postura es la del equipo donde corre padrino, no la de un archivo de eventos: "
                 "córrelo en ese equipo, sin --desde-archivo.")


def comando(args, leer, plataforma):
    """`padrino postura`, igual en las dos plataformas. leer: la función de la plataforma."""
    if getattr(args, "desde_archivo", None) or getattr(args, "servidor", None):
        print(AVISO_ARCHIVO)
        return 1
    postura = con_respaldo(leer(), args, plataforma)
    print(en_texto(postura))
    if getattr(args, "salida", None):
        print(f"\nPostura guardada: {guardar(postura, args.salida, plataforma)}")
    return 0


def para_analisis(args, leer, plataforma):
    """La postura para `padrino analizar --postura`, o None (con el motivo en pantalla)."""
    if not getattr(args, "postura", False):
        return None
    if getattr(args, "desde_archivo", None) or getattr(args, "servidor", None):
        print("Sin postura: " + AVISO_ARCHIVO)
        return None
    return con_respaldo(leer(), args, plataforma)
