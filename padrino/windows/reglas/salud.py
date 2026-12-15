"""Reglas de salud del sistema: apagados, pantallazos azules, disco, hardware,
driver de video, aplicaciones y servicios.

Los mensajes de Windows salen en el idioma del sistema, por eso las regex de
extracción aceptan español e inglés.
"""

from padrino.nucleo.catalogo import reglas_de

from . import Regla

# Patrones para sacar el nombre del servicio en los eventos del Service Control Manager
_SERVICIO = (
    r"El servicio\s+(.+?)\s+(?:termin[oó]|se termin[oó]|no pudo)",
    r"con el servicio\s+(.+?)\.?\s*$",
    r"The\s+(.+?)\s+service\s+(?:terminated|failed)",
    r"to connect to the\s+(.+?)\s+service",
)
_DISCO = (r"(\\Device\\Harddisk\d+\\DR\d+)",)

REGLAS_SALUD = (
    Regla(
        clave="pantallazo_azul",
        titulo="Pantallazo azul (BSOD)",
        ids=frozenset({1001}),
        fuentes=frozenset({"bugcheck", "microsoft-windows-wer-systemerrorreporting"}),
        gravedad="alta",
        explicacion="Windows se detuvo por un error grave y se reinició.",
        recomendacion="Anota el código de error, actualiza drivers (sobre todo video y chipset) "
                      "y revisa la memoria con 'Diagnóstico de memoria de Windows'.",
        logs=frozenset({"System"}),
        extraer=(r"(0x[0-9a-f]{8})",),
    ),
    Regla(
        clave="apagado_inesperado",
        titulo="Apagado inesperado",
        ids=frozenset({41}),
        fuentes=frozenset({"microsoft-windows-kernel-power"}),
        gravedad="alta",
        explicacion="El equipo se reinició sin apagarse correctamente: corte de luz, "
                    "cuelgue total o botón de encendido presionado.",
        recomendacion="Si no fue un corte de luz, revisa temperaturas, la fuente de poder "
                      "y si coincide con un pantallazo azul.",
        logs=frozenset({"System"}),
    ),
    Regla(
        clave="hardware_whea",
        titulo="Error de hardware (WHEA)",
        ids=frozenset({17, 18, 19, 47}),
        fuentes=frozenset({"microsoft-windows-whea-logger"}),
        gravedad="alta",
        explicacion="El procesador, la memoria o un bus (PCIe) reportó un error de hardware.",
        recomendacion="Quita overclocks, actualiza la BIOS y prueba la memoria RAM.",
        logs=frozenset({"System"}),
    ),
    Regla(
        clave="disco_sector",
        titulo="Sector dañado en disco",
        ids=frozenset({7}),
        fuentes=frozenset({"disk"}),
        gravedad="alta",
        explicacion="El disco tiene sectores que no se pueden leer.",
        recomendacion="Respalda tus archivos cuanto antes y revisa la salud del disco "
                      "(CrystalDiskInfo o 'chkdsk /r').",
        logs=frozenset({"System"}),
        extraer=_DISCO,
    ),
    Regla(
        clave="disco_controlador",
        titulo="Error del controlador de disco",
        ids=frozenset({11}),
        fuentes=frozenset({"disk"}),
        gravedad="alta",
        explicacion="Falló la comunicación con el disco (cable, puerto o controlador).",
        recomendacion="Revisa cables y puerto SATA/USB; si es externo, prueba otro puerto.",
        logs=frozenset({"System"}),
        extraer=_DISCO,
    ),
    Regla(
        clave="fs_danado",
        titulo="Sistema de archivos dañado",
        # Solo el 55: el 98 aparece en cada arranque y casi siempre dice "volumen sano"
        ids=frozenset({55}),
        fuentes=frozenset({"ntfs", "microsoft-windows-ntfs"}),
        gravedad="alta",
        explicacion="NTFS encontró estructuras dañadas en un volumen.",
        recomendacion="Ejecuta 'chkdsk <unidad>: /f' y respalda tus archivos.",
        logs=frozenset({"System"}),
    ),
    Regla(
        clave="cierre_inesperado",
        titulo="El apagado anterior fue inesperado",
        ids=frozenset({6008}),
        fuentes=frozenset({"eventlog"}),
        gravedad="media",
        explicacion="Al encender, Windows detectó que la vez anterior no se apagó bien.",
        recomendacion="Suele acompañar a los apagados inesperados (Kernel-Power 41).",
        logs=frozenset({"System"}),
    ),
    Regla(
        clave="disco_paginacion",
        titulo="Error de disco durante paginación",
        ids=frozenset({51}),
        fuentes=frozenset({"disk"}),
        gravedad="media",
        explicacion="Hubo un error al leer o escribir memoria virtual en el disco.",
        recomendacion="Si se repite, revisa la salud del disco; si es USB, puede ser una desconexión.",
        logs=frozenset({"System"}),
        extraer=_DISCO,
    ),
    Regla(
        clave="disco_reintento",
        titulo="Reintentos de lectura/escritura en disco",
        ids=frozenset({153}),
        fuentes=frozenset({"disk"}),
        gravedad="media",
        explicacion="El disco tardó en responder y Windows tuvo que reintentar.",
        recomendacion="Si es frecuente, el disco o su cable pueden estar fallando.",
        logs=frozenset({"System"}),
        extraer=_DISCO,
    ),
    Regla(
        clave="driver_video",
        titulo="El driver de video se reinició",
        ids=frozenset({4101, 153, 13, 14}),
        fuentes=frozenset({"display", "nvlddmkm", "amdkmdag", "amdwddmg"}),
        gravedad="media",
        explicacion="La tarjeta de video dejó de responder y Windows reinició su driver "
                    "(pantalla negra o parpadeo unos segundos).",
        recomendacion="Actualiza o reinstala el driver de video y revisa la temperatura de la GPU.",
        logs=frozenset({"System"}),
    ),
    Regla(
        clave="servicio_caido",
        titulo="Servicio detenido inesperadamente",
        ids=frozenset({7031, 7034}),
        fuentes=frozenset({"service control manager"}),
        gravedad="media",
        explicacion="Un servicio de Windows o de un programa se cerró por error.",
        recomendacion="Si es siempre el mismo, actualiza o reinstala el programa al que pertenece.",
        logs=frozenset({"System"}),
        extraer=_SERVICIO,
    ),
    Regla(
        clave="app_error",
        titulo="Aplicación cerrada por error",
        ids=frozenset({1000}),
        fuentes=frozenset({"application error"}),
        gravedad="media",
        explicacion="Un programa se cerró de golpe por un error.",
        recomendacion="Actualiza el programa; si es siempre el mismo módulo, reinstálalo.",
        logs=frozenset({"Application"}),
        extraer=(r"(?:Nombre de la aplicaci[oó]n con errores|Faulting application name):\s*([^,\s]+)",),
    ),
    Regla(
        clave="servicio_no_inicia",
        titulo="Servicio que no pudo iniciar",
        ids=frozenset({7000, 7009}),
        fuentes=frozenset({"service control manager"}),
        gravedad="baja",
        explicacion="Un servicio no arrancó o tardó demasiado en hacerlo.",
        recomendacion="Si es de un programa que ya no usas, desinstálalo o desactiva el servicio.",
        logs=frozenset({"System"}),
        extraer=_SERVICIO,
    ),
    Regla(
        clave="app_colgada",
        titulo="Aplicación que dejó de responder",
        ids=frozenset({1002}),
        fuentes=frozenset({"application hang"}),
        gravedad="baja",
        explicacion="Un programa se congeló y se cerró.",
        recomendacion="Si se repite, actualiza el programa o revisa si el equipo se queda sin memoria.",
        logs=frozenset({"Application"}),
        extraer=(r"(?:El programa|The program)\s+(\S+)",),
    ),
)

# Copias de seguridad de Windows Server (wbadmin). El proveedor Microsoft-Windows-Backup escribe cada
# operación en su canal propio y, con otro Event ID, en Application: aquí se usa Application, que se
# lee sin administrador y sin contar dos veces. Los IDs y sus mensajes salen del manifiesto del
# proveedor (Get-WinEvent -ListProvider Microsoft-Windows-Backup).
_BACKUP = frozenset({"microsoft-windows-backup"})
_APPLICATION = frozenset({"Application"})

REGLAS_RESPALDO = (
    Regla(
        clave="respaldo_fallido",
        titulo="Copia de seguridad de Windows Server fallida",
        # 517 error con código · 518 otra operación en curso · 521 falló la instantánea (VSS)
        # 526 y 528 choque con la directiva de grupo · 527 recuperación en curso desde otro cliente
        # 544 no se pudo contactar al motor · 545 no se encontró la programación
        # 546 no se pudo iniciar · 561 no se encontró la ubicación · 564 carpeta compartida inaccesible
        ids=frozenset({517, 518, 521, 526, 527, 528, 544, 545, 546, 561, 564}),
        fuentes=_BACKUP,
        gravedad="alta",
        explicacion="La copia de seguridad programada no se hizo. Si sigue así, el día que se "
                    "necesite recuperar algo no habrá un respaldo reciente.",
        recomendacion="Lee el mensaje del evento (dice el código y la causa), corrígelo y corre una "
                      "copia a mano desde 'Copias de seguridad de Windows Server' para confirmar.",
        logs=_APPLICATION,
    ),
    Regla(
        clave="respaldo_danado",
        titulo="Catálogo de copias de seguridad dañado",
        ids=frozenset({514}),
        fuentes=_BACKUP,
        gravedad="alta",
        explicacion="Windows ya no puede leer la lista de copias de seguridad: sin ella no se "
                    "puede recuperar desde ese respaldo.",
        recomendacion="Recupera el catálogo desde la ubicación del respaldo (wbadmin restore "
                      "catalog) o, si no se puede, haz un respaldo completo nuevo cuanto antes.",
        logs=_APPLICATION,
    ),
    Regla(
        clave="respaldo_con_errores",
        titulo="Copia de seguridad de Windows Server con errores",
        # 519 volúmenes sin respaldar · 525 clústeres dañados en un volumen · 547 archivos sin
        # respaldar · 565 una aplicación quedó fuera · 658 falta un volumen de la lista
        ids=frozenset({519, 525, 547, 565, 658}),
        fuentes=_BACKUP,
        gravedad="media",
        explicacion="La copia se hizo, pero algo quedó fuera: un volumen, unos archivos o una "
                    "aplicación (por ejemplo, una base de datos).",
        recomendacion="Revisa en el evento qué quedó fuera y por qué (archivo en uso, volumen "
                      "desconectado, disco con sectores dañados) y vuelve a correr la copia.",
        logs=_APPLICATION,
    ),
    Regla(
        clave="respaldo_desactivado",
        titulo="Copia de seguridad programada cancelada",
        ids=frozenset({610, 612}),
        fuentes=_BACKUP,
        gravedad="media",
        explicacion="Alguien quitó la copia de seguridad programada: desde ese momento no se hacen "
                    "respaldos solos. Quitarla también es un paso común antes de un ransomware.",
        recomendacion="Confirma quién la quitó y por qué; si nadie lo sabe, vuelve a programarla y "
                      "revisa la actividad de seguridad de ese día.",
        logs=_APPLICATION,
    ),
)

# Solo para eventos de windows; comprueba claves y gravedades contra padrino.nucleo.catalogo
REGLAS_SALUD = reglas_de("windows", "salud", REGLAS_SALUD + REGLAS_RESPALDO)
