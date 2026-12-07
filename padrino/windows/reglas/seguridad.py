"""Reglas de seguridad: inicios de sesión, cuentas, privilegios, logs borrados
y servicios nuevos.

La mayoría vienen del log Security, que solo se puede leer como administrador.
Para sacar cuentas, IPs y grupos se usan los campos crudos del evento
("datos"), cuya posición es fija en cada Event ID y no depende del idioma de
Windows. Referencia de posiciones: documentación de Microsoft de cada evento
(p. ej. "4625(F): An account failed to log on").

Uso responsable: revisa solo equipos propios o que administres con permiso.
"""

from padrino.nucleo.catalogo import reglas_de

from . import Regla, dato

_SECURITY = frozenset({"Security"})
_AUDITORIA = frozenset({"microsoft-windows-security-auditing"})
_SID_ADMINISTRADORES = "S-1-5-32-544"
_INICIO_REMOTO = "10"   # LogonType 10 = RemoteInteractive (Escritorio remoto)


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
)

# Solo para eventos de windows; comprueba claves y gravedades contra padrino.nucleo.catalogo
REGLAS_SEGURIDAD = reglas_de("windows", "seguridad", REGLAS_SEGURIDAD)
