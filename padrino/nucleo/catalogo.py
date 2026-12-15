"""Catálogo único de hallazgos: qué claves existen, en qué plataformas y con qué gravedad.

Es la fuente de verdad para juntar Windows y Linux en un mismo reporte:

- **clave** única. Cuando el problema es el mismo en las dos plataformas, la
  clave es la misma (`inicio_fallido` es RDP en Windows y SSH en Linux).
- **título común**, sin detalles de plataforma, para reportes que juntan
  equipos (cada regla conserva su título específico: "...por SSH").
- **categoría**: "salud" o "seguridad".
- **gravedad por plataforma**. Casi siempre es la misma; si difiere, la nota
  explica por qué.

Cada archivo de reglas se registra con `reglas_de(plataforma, categoria, reglas)`,
que marca las reglas con su plataforma y comprueba que coincidan con el
catálogo. Una regla con una clave que no está aquí, o con otra gravedad, falla
al importar: así el catálogo no se queda viejo sin que nadie lo note.
"""

from dataclasses import dataclass

from .reglas import de_plataforma

CATEGORIAS = ("salud", "seguridad")


@dataclass(frozen=True)
class Entrada:
    clave: str
    titulo: str          # título común a las plataformas
    categoria: str       # "salud" o "seguridad"
    gravedades: tuple    # (("windows", "alta"), ("linux", "alta"))
    nota: str = ""       # por qué difiere algo entre plataformas
    derivada: bool = False   # no la evalúa un archivo de reglas: se arma con otras (ver nota)

    @property
    def plataformas(self):
        return tuple(p for p, _ in self.gravedades)

    def gravedad(self, plataforma):
        return dict(self.gravedades).get(plataforma)


def _e(clave, titulo, categoria, windows=None, linux=None, nota="", derivada=False):
    gravedades = tuple((p, g) for p, g in (("windows", windows), ("linux", linux)) if g)
    return Entrada(clave, titulo, categoria, gravedades, nota, derivada)


_ENTRADAS = (
    # --- Salud: en las dos plataformas ---
    _e("apagado_inesperado", "Apagado inesperado", "salud", windows="alta", linux="alta"),
    _e("disco_sector", "Error de lectura o escritura en disco", "salud", windows="alta", linux="alta"),
    _e("disco_controlador", "Error de comunicación con el disco", "salud", windows="alta", linux="alta"),
    _e("fs_danado", "Sistema de archivos dañado", "salud", windows="alta", linux="alta"),
    _e("servicio_caido", "Servicio caído", "salud", windows="media", linux="media"),
    _e("servicio_no_inicia", "Servicio que no inicia", "salud", windows="baja", linux="baja"),
    _e("app_error", "Programa cerrado por error", "salud", windows="media", linux="media"),
    # --- Salud: solo Windows ---
    _e("pantallazo_azul", "Pantallazo azul (BSOD)", "salud", windows="alta"),
    _e("hardware_whea", "Error de hardware (WHEA)", "salud", windows="alta"),
    _e("cierre_inesperado", "El apagado anterior fue inesperado", "salud", windows="media"),
    _e("disco_reintento", "Reintentos de lectura o escritura en disco", "salud", windows="media"),
    _e("disco_paginacion", "Error de disco durante la paginación", "salud", windows="media"),
    _e("driver_video", "El driver de video se reinició", "salud", windows="media"),
    _e("app_colgada", "Programa que dejó de responder", "salud", windows="baja"),
    # Copias de seguridad de Windows Server (R.8)
    _e("respaldo_fallido", "Copia de seguridad fallida", "salud", windows="alta"),
    _e("respaldo_danado", "Catálogo de copias de seguridad dañado", "salud", windows="alta"),
    _e("respaldo_con_errores", "Copia de seguridad con errores", "salud", windows="media"),
    _e("respaldo_desactivado", "Copia de seguridad programada cancelada", "salud", windows="media"),
    # --- Salud: solo Linux ---
    _e("kernel_panic", "Error grave del kernel (panic / oops)", "salud", linux="alta"),
    _e("smart_falla", "Disco con alerta SMART", "salud", linux="alta"),
    _e("memoria_agotada", "Memoria agotada", "salud", linux="media"),
    _e("disco_lleno", "Disco lleno", "salud", linux="media"),
    _e("sobrecalentamiento", "Sobrecalentamiento", "salud", linux="media"),
    _e("actualizacion_fallida", "Actualización automática fallida", "salud", linux="baja"),
    # --- Seguridad: en las dos plataformas ---
    _e("log_borrado", "Registros borrados o vaciados", "seguridad", windows="alta", linux="alta"),
    _e("usuario_creado", "Usuario creado", "seguridad", windows="alta", linux="alta"),
    _e("admin_agregado", "Usuario agregado a un grupo de administradores", "seguridad",
       windows="alta", linux="alta"),
    _e("inicio_fallido", "Inicios de sesión fallidos", "seguridad", windows="baja", linux="media",
       nota="En Windows casi siempre es una contraseña mal tecleada en el propio equipo; en Linux "
            "es SSH, que llega desde la red. En las dos sube a alta si hay una ráfaga."),
    _e("inicio_remoto", "Inicio de sesión remoto", "seguridad", windows="media", linux="media"),
    _e("servicio_instalado", "Servicio nuevo instalado o habilitado", "seguridad",
       windows="media", linux="media"),
    _e("fuera_de_horario", "Actividad fuera de horario", "seguridad", windows="alta", linux="alta",
       derivada=True,
       nota="Solo con --horario: inicios remotos, cuentas creadas y administradores agregados fuera "
            "del horario de la empresa (padrino/nucleo/horario.py)."),
    # --- Seguridad: solo Windows ---
    _e("cuenta_bloqueada", "Cuenta bloqueada", "seguridad", windows="media"),
    # Microsoft Defender (canal Defender/Operational) y señales previas a un ransomware
    _e("amenaza_detectada", "El antivirus detectó una amenaza", "seguridad", windows="media"),
    _e("amenaza_sin_eliminar", "El antivirus no pudo eliminar una amenaza", "seguridad", windows="alta"),
    _e("antivirus_apagado", "Antivirus o protección en tiempo real apagados", "seguridad", windows="alta"),
    _e("antivirus_alterado", "Intento de cambiar el antivirus bloqueado", "seguridad", windows="media"),
    _e("antivirus_sin_actualizar", "El antivirus no pudo actualizarse", "seguridad", windows="baja"),
    _e("auditoria_cambiada", "Se cambió la política de auditoría", "seguridad", windows="media"),
    _e("tarea_creada", "Tarea programada nueva", "seguridad", windows="media"),
    _e("copias_borradas", "Borrado de copias de seguridad de Windows", "seguridad", windows="alta"),
    # --- Seguridad: solo Linux ---
    _e("inicio_root_remoto", "Inicio de sesión remoto como root", "seguridad", linux="alta"),
    _e("sudo_fallido", "Intentos fallidos de sudo", "seguridad", linux="media"),
    _e("cron_modificado", "Tareas programadas modificadas", "seguridad", linux="media"),
    _e("firewall_modificado", "Firewall modificado o apagado", "seguridad", linux="media"),
    _e("su_root", "Cambio a root con su", "seguridad", linux="baja"),
)

CATALOGO = {e.clave: e for e in _ENTRADAS}


class FueraDeCatalogo(ValueError):
    """Una regla no coincide con el catálogo (clave, plataforma, categoría o gravedad)."""


def entrada(clave):
    """La entrada del catálogo para `clave`, o None."""
    return CATALOGO.get(clave)


def titulo(clave):
    """Título común de una clave; la propia clave si no está en el catálogo."""
    e = CATALOGO.get(clave)
    return e.titulo if e else clave


def verificar(regla, plataforma, categoria):
    """Lanza FueraDeCatalogo si la regla no coincide con su entrada del catálogo."""
    e = CATALOGO.get(regla.clave)
    if e is None:
        raise FueraDeCatalogo(f"{regla.clave}: no está en el catálogo (padrino/nucleo/catalogo.py)")
    if e.categoria != categoria:
        raise FueraDeCatalogo(f"{regla.clave}: es de {e.categoria} en el catálogo, no de {categoria}")
    esperada = e.gravedad(plataforma)
    if esperada is None:
        raise FueraDeCatalogo(f"{regla.clave}: el catálogo no la tiene para {plataforma}")
    if regla.gravedad != esperada:
        raise FueraDeCatalogo(f"{regla.clave}: gravedad {regla.gravedad!r} en {plataforma}, "
                              f"el catálogo dice {esperada!r}")


def reglas_de(plataforma, categoria, reglas):
    """Marca las reglas con su plataforma y comprueba que coincidan con el catálogo."""
    if categoria not in CATEGORIAS:
        raise ValueError(f"categoría desconocida: {categoria!r}")
    marcadas = de_plataforma(plataforma, reglas)
    for regla in marcadas:
        verificar(regla, plataforma, categoria)
    return marcadas
