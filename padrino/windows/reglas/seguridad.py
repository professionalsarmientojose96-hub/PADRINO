"""Reglas de seguridad: inicios de sesión, cuentas, privilegios, logs borrados
y servicios nuevos.

La mayoría vienen del log Security, que solo se puede leer como administrador.
Para sacar cuentas, IPs y grupos se usan los campos crudos del evento
("datos"), cuya posición es fija en cada Event ID y no depende del idioma de
Windows. Referencia de posiciones: documentación de Microsoft de cada evento
(p. ej. "4625(F): An account failed to log on").

Uso responsable: revisa solo equipos propios o que administres con permiso.
"""

import re

from padrino.nucleo.catalogo import reglas_de

from . import Regla, dato

_SECURITY = frozenset({"Security"})
_AUDITORIA = frozenset({"microsoft-windows-security-auditing"})
_SID_ADMINISTRADORES = "S-1-5-32-544"
_INICIO_REMOTO = "10"   # LogonType 10 = RemoteInteractive (Escritorio remoto)
_DEFENDER = frozenset({"microsoft-windows-windows defender"})
_LOG_DEFENDER = frozenset({"Defender"})


def _cuenta_y_origen(pos_cuenta, pos_ip):
    """'pepe desde 10.0.0.5', 'pepe (local)' o '(cuenta sin nombre) (local)'.

    Windows a veces deja vacía la cuenta (p. ej. con runas y contraseña
    incorrecta); aun así sirve saber si el intento fue local o remoto.
    """
    def obtener(evento):
        cuenta = dato(evento, pos_cuenta) or "(cuenta sin nombre)"
        ip = dato(evento, pos_ip)
        if ip in ("127.0.0.1", "::1"):
            return f"{cuenta} (local)"
        return f"{cuenta} desde {ip}" if ip else cuenta
    return obtener


def _primer_dato(*posiciones):
    def obtener(evento):
        return next((v for v in (dato(evento, p) for p in posiciones) if v), "")
    return obtener


def campo(evento, nombre, posicion):
    """Dato por nombre (canales modernos: `campos`) o, si no viene, por su posición fija."""
    return ((evento.get("campos") or {}).get(nombre) or "").strip() or dato(evento, posicion)


# Comandos con los que un ransomware borra las copias de seguridad de Windows antes de cifrar,
# para que no se puedan recuperar los archivos. Se buscan en la línea de comandos del 4688.
# El programa como comando (inicio de línea, tras espacio, barra o comilla) y luego un espacio:
# así "C:\vssadmin\delete shadows.txt" no cuenta.
_PROGRAMA = r"(?:^|[\s\\/\"']){}(?:\.exe)?[\"']?\s+.*"
_BORRA_COPIAS = (
    (re.compile(_PROGRAMA.format("vssadmin") + r"\bdelete\s+shadows", re.I), "vssadmin delete shadows"),
    (re.compile(_PROGRAMA.format("vssadmin") + r"\bresize\s+shadowstorage", re.I), "vssadmin resize shadowstorage"),
    (re.compile(_PROGRAMA.format("wmic") + r"\bshadowcopy\b.*\bdelete", re.I), "wmic shadowcopy delete"),
    (re.compile(_PROGRAMA.format("wbadmin") + r"\bdelete\s+(catalog|backup|systemstatebackup)", re.I),
     "wbadmin delete"),
    (re.compile(_PROGRAMA.format("bcdedit") + r"\brecoveryenabled\s+no", re.I), "bcdedit recoveryenabled no"),
    (re.compile(r"win32_shadowcopy.*\.delete\(|remove-ciminstance.*win32_shadowcopy|"
                r"win32_shadowcopy.*remove-ciminstance", re.I), "Win32_ShadowCopy (borrado)"),
)


def comando_que_borra_copias(evento):
    """El comando reconocido ("vssadmin delete shadows"...) o "" si la línea no borra copias.

    Se reporta el comando genérico y no la línea completa, que puede traer rutas y usuarios.
    """
    linea = campo(evento, "CommandLine", 8)
    return next((nombre for patron, nombre in _BORRA_COPIAS if patron.search(linea)), "")


REGLAS_SEGURIDAD = (
    Regla(
        clave="log_borrado",
        titulo="Se borró un registro de eventos",
        ids=frozenset({1102, 104}),
        fuentes=frozenset({"microsoft-windows-eventlog", "eventlog"}),
        gravedad="alta",
        explicacion="Alguien vació el log de seguridad (1102) o el del sistema (104). "
                    "Es una forma común de ocultar actividad.",
        recomendacion="Si no lo hiciste tú, revisa qué cuentas tienen permisos de "
                      "administrador y cambia sus contraseñas.",
        logs=frozenset({"Security", "System"}),
    ),
    Regla(
        clave="admin_agregado",
        titulo="Usuario agregado al grupo Administradores",
        ids=frozenset({4732}),
        fuentes=_AUDITORIA,
        gravedad="alta",
        explicacion="Una cuenta obtuvo permisos de administrador en el equipo.",
        recomendacion="Confirma que fue intencional; si no, quítala del grupo "
                      "(lusrmgr.msc o 'net localgroup Administradores').",
        logs=_SECURITY,
        condicion=lambda e: dato(e, 4) == _SID_ADMINISTRADORES,
        obtener_objeto=_primer_dato(0, 1),   # nombre del miembro o, si no viene, su SID
    ),
    Regla(
        clave="usuario_creado",
        titulo="Se creó una cuenta de usuario",
        ids=frozenset({4720}),
        fuentes=_AUDITORIA,
        gravedad="alta",
        explicacion="Se agregó una cuenta local nueva al equipo.",
        recomendacion="Si nadie la creó a propósito, desactívala y revisa el equipo.",
        logs=_SECURITY,
        obtener_objeto=_primer_dato(0),
    ),
    Regla(
        clave="inicio_fallido",
        titulo="Inicios de sesión fallidos",
        ids=frozenset({4625}),
        fuentes=_AUDITORIA,
        gravedad="baja",
        explicacion="Alguien escribió mal la contraseña. Unos pocos son normales; muchos "
                    "en pocos minutos pueden ser un intento de adivinarla (fuerza bruta).",
        recomendacion="Si hay ráfagas que no reconoces, usa contraseñas largas, activa el "
                      "bloqueo de cuenta y desactiva el Escritorio remoto si no lo usas.",
        logs=_SECURITY,
        obtener_objeto=_cuenta_y_origen(5, 19),
        umbral=(5, 10),          # 5 fallos en 10 minutos
        gravedad_umbral="alta",
    ),
    Regla(
        clave="cuenta_bloqueada",
        titulo="Cuenta bloqueada",
        ids=frozenset({4740}),
        fuentes=_AUDITORIA,
        gravedad="media",
        explicacion="Windows bloqueó una cuenta por demasiados intentos fallidos.",
        recomendacion="Revisa los inicios de sesión fallidos de esa cuenta.",
        logs=_SECURITY,
        obtener_objeto=_primer_dato(0),
    ),
    Regla(
        clave="inicio_remoto",
        titulo="Inicio de sesión por Escritorio remoto",
        ids=frozenset({4624}),
        fuentes=_AUDITORIA,
        gravedad="media",
        explicacion="Alguien entró al equipo por Escritorio remoto (RDP).",
        recomendacion="Si no reconoces la cuenta o la IP, cambia la contraseña y "
                      "desactiva el Escritorio remoto.",
        logs=_SECURITY,
        condicion=lambda e: dato(e, 8) == _INICIO_REMOTO,
        obtener_objeto=_cuenta_y_origen(5, 18),
    ),
    Regla(
        clave="servicio_instalado",
        titulo="Se instaló un servicio nuevo",
        ids=frozenset({7045, 4697}),
        fuentes=frozenset({"service control manager"}) | _AUDITORIA,
        gravedad="media",
        explicacion="Se registró un servicio que arranca con Windows. Es normal al instalar "
                    "programas o drivers, pero también es una técnica de malware para "
                    "quedarse en el equipo.",
        recomendacion="Verifica que reconoces cada servicio; si no, busca su nombre y "
                      "revisa el equipo con tu antivirus.",
        logs=frozenset({"System", "Security"}),
        # 7045 (System): nombre en la posición 0. 4697 (Security): en la 4.
        obtener_objeto=lambda e: dato(e, 0) if e["event_id"] == 7045 else dato(e, 4),
    ),
    Regla(
        clave="amenaza_detectada",
        titulo="Microsoft Defender detectó una amenaza",
        ids=frozenset({1116}),
        fuentes=_DEFENDER,
        gravedad="media",
        explicacion="El antivirus encontró un programa malicioso o no deseado. Casi siempre lo "
                    "pone en cuarentena solo, pero quiere decir que algo llegó al equipo: un "
                    "correo, una descarga o una memoria USB.",
        recomendacion="Abre Seguridad de Windows > Protección contra virus y amenazas > Historial "
                      "de protección y confirma que la amenaza quedó en cuarentena o eliminada. "
                      "Pregunta al usuario de dónde vino (correo, sitio, USB) para que no se repita.",
        logs=_LOG_DEFENDER,
        obtener_objeto=lambda e: campo(e, "Threat Name", 7),
    ),
    Regla(
        clave="amenaza_sin_eliminar",
        titulo="Microsoft Defender no pudo eliminar una amenaza",
        ids=frozenset({1118, 1119}),
        fuentes=_DEFENDER,
        gravedad="alta",
        explicacion="El antivirus detectó una amenaza pero falló al limpiarla: puede seguir activa "
                    "en el equipo.",
        recomendacion="Desconecta el equipo de la red, corre un examen sin conexión de Microsoft "
                      "Defender (Seguridad de Windows > Opciones de examen) y no lo vuelvas a "
                      "conectar hasta que el historial diga que quedó eliminada.",
        logs=_LOG_DEFENDER,
        obtener_objeto=lambda e: campo(e, "Threat Name", 7),
    ),
    Regla(
        clave="antivirus_apagado",
        titulo="Se apagó el antivirus o su protección en tiempo real",
        ids=frozenset({5001, 5010, 5012}),
        fuentes=_DEFENDER,
        gravedad="alta",
        explicacion="Microsoft Defender dejó de revisar los archivos al momento (5001) o se apagó "
                    "el análisis (5010, 5012). Apagar el antivirus es de lo primero que hace un "
                    "atacante antes de instalar un ransomware.",
        recomendacion="Vuelve a encenderlo en Seguridad de Windows > Protección contra virus y "
                      "amenazas. Si no lo apagaste tú ni otro antivirus instalado, revisa quién "
                      "tiene permisos de administrador y activa la protección contra alteraciones.",
        logs=_LOG_DEFENDER,
    ),
    Regla(
        clave="antivirus_alterado",
        titulo="Se bloqueó un intento de cambiar Microsoft Defender",
        ids=frozenset({5013}),
        fuentes=_DEFENDER,
        gravedad="media",
        explicacion="La protección contra alteraciones impidió un cambio en el antivirus. Puede ser "
                    "un programa legítimo mal hecho o alguien intentando apagarlo.",
        recomendacion="Revisa qué programas se instalaron ese día. Si nadie intentó cambiar el "
                      "antivirus, revisa el equipo con un examen completo.",
        logs=_LOG_DEFENDER,
    ),
    Regla(
        clave="antivirus_sin_actualizar",
        titulo="Microsoft Defender no pudo actualizarse",
        ids=frozenset({2001, 2003, 2004}),
        fuentes=_DEFENDER,
        gravedad="baja",
        explicacion="Falló la actualización de las firmas o del motor del antivirus. Una falla "
                    "suelta es normal (sin internet en ese momento); si se repite por días, el "
                    "antivirus no reconoce las amenazas nuevas.",
        recomendacion="Abre Seguridad de Windows y pulsa 'Buscar actualizaciones'. Si sigue "
                      "fallando, revisa la conexión, el proxy y Windows Update.",
        logs=_LOG_DEFENDER,
    ),
    Regla(
        clave="auditoria_cambiada",
        titulo="Se cambió la política de auditoría",
        ids=frozenset({4719}),
        fuentes=_AUDITORIA,
        gravedad="media",
        explicacion="Cambió qué registra Windows en el log de seguridad. Un atacante la apaga para "
                    "no dejar rastro; en una red con dominio también la cambian las directivas de "
                    "grupo, y ahí es normal.",
        recomendacion="Si el equipo no está en un dominio y nadie cambió la auditoría, revísala "
                      "como administrador con 'auditpol /get /category:*' y vuelve a activarla.",
        logs=_SECURITY,
    ),
    Regla(
        clave="tarea_creada",
        titulo="Se creó una tarea programada",
        ids=frozenset({4698}),
        fuentes=_AUDITORIA,
        gravedad="media",
        explicacion="Se registró una tarea que se ejecuta sola. Los programas la usan para "
                    "actualizarse, y el malware para volver a arrancar después de reiniciar. "
                    "Solo se ve si está activada la auditoría de 'Otros eventos de acceso a objetos'.",
        recomendacion="Abre el Programador de tareas y busca la tarea por su nombre: si no reconoces "
                      "el programa que ejecuta, desactívala y revisa el equipo con el antivirus.",
        logs=_SECURITY,
        obtener_objeto=lambda e: campo(e, "TaskName", 4),
    ),
    Regla(
        clave="copias_borradas",
        titulo="Se borraron copias de seguridad de Windows",
        ids=frozenset({4688}),
        fuentes=_AUDITORIA,
        gravedad="alta",
        explicacion="Se ejecutó un comando que borra las instantáneas o el catálogo de respaldos, "
                    "o que apaga la recuperación al arrancar. Es el paso previo típico de un "
                    "ransomware: deja los archivos sin forma de recuperarlos. Solo se ve si la "
                    "auditoría de procesos incluye la línea de comandos.",
        recomendacion="Trátalo como un incidente: desconecta el equipo de la red, no lo apagues, y "
                      "revisa de inmediato que los respaldos fuera del equipo (NAS, nube, USB) "
                      "estén completos y desconectados.",
        logs=_SECURITY,
        condicion=lambda e: bool(comando_que_borra_copias(e)),
        obtener_objeto=comando_que_borra_copias,
    ),
)

# Solo para eventos de windows; comprueba claves y gravedades contra padrino.nucleo.catalogo
REGLAS_SEGURIDAD = reglas_de("windows", "seguridad", REGLAS_SEGURIDAD)
