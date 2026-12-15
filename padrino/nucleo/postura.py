"""Postura del equipo (tareas R.4 y R.5): su estado de seguridad hoy, no lo que pasó.

    padrino postura                       las revisiones en pantalla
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
import textwrap
from dataclasses import dataclass
from datetime import datetime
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
    postura = leer()
    print(en_texto(postura))
    if getattr(args, "salida", None):
        print(f"\nPostura guardada: {guardar(postura, args.salida, plataforma)}")
    return 0


def para_analisis(args, leer):
    """La postura para `padrino analizar --postura`, o None (con el motivo en pantalla)."""
    if not getattr(args, "postura", False):
        return None
    if getattr(args, "desde_archivo", None) or getattr(args, "servidor", None):
        print("Sin postura: " + AVISO_ARCHIVO)
        return None
    return leer()
