"""Reglas de salud del sistema para Linux: kernel, disco, memoria, temperatura,
servicios, programas y actualizaciones.

Cada regla reconoce sus eventos por fuente (el programa que escribió el
mensaje) y patrones de texto. Los mensajes del kernel y de systemd salen en
inglés en todas las distros, así que basta con una versión de cada patrón.

Claves compartidas con AWELA (mismo problema en Windows y Linux, para que
PADRINO pueda unirlos): apagado_inesperado, disco_sector, disco_controlador,
servicio_caido, servicio_no_inicia, app_error. Las demás son propias de Linux.

Las reglas se evalúan en orden y un evento cuenta para una sola, por eso las
más específicas (actualizaciones) van antes que las generales (servicios).
"""

from padrino.nucleo.catalogo import reglas_de

from . import Regla

FUENTE_ARRANQUES = "awelo"   # fuente de los eventos que genera padrino.linux.arranques

REGLAS_SALUD = (
    Regla(
        clave="apagado_inesperado",
        titulo="Apagado inesperado",
        fuentes=frozenset({FUENTE_ARRANQUES}),
        patrones=(r"sin un apagado limpio",),
        gravedad="alta",
        explicacion="Un arranque terminó sin que el sistema se apagara correctamente: corte de "
                    "luz, cuelgue total, botón de encendido o, en WSL, la máquina virtual se "
                    "cerró de golpe.",
        recomendacion="Si no fue un corte de luz, revisa si coincide con un kernel panic, "
                      "falta de memoria o sobrecalentamiento, y mira los últimos mensajes de "
                      "ese arranque con: journalctl -b -1 -e",
    ),
    Regla(
        clave="kernel_panic",
        titulo="Error grave del kernel (panic / oops)",
        fuentes=frozenset({"kernel"}),
        patrones=(r"Kernel panic", r"\bOops:", r"\bBUG: (?P<objeto>[^\n]{1,60})",
                  r"general protection fault, .* (?:kernel|Tainted)"),
        gravedad="alta",
        explicacion="El núcleo de Linux encontró un error del que no siempre puede "
                    "recuperarse; es el equivalente al pantallazo azul de Windows.",
        recomendacion="Actualiza el kernel y los drivers (sobre todo los de terceros, como "
                      "NVIDIA o VirtualBox) y prueba la memoria RAM con memtest86+.",
    ),
    Regla(
        clave="disco_sector",
        titulo="Error de lectura/escritura en disco",
        fuentes=frozenset({"kernel"}),
        patrones=(r"I/O error, dev (?P<objeto>\w+)", r"Buffer I/O error on dev(?:ice)? (?P<objeto>\w+)",
                  r"(?P<objeto>sd[a-z]+|nvme\d+n\d+).*(?:Medium Error|Unrecovered read error)"),
        gravedad="alta",
        explicacion="El disco no pudo leer o escribir algunos datos: puede tener sectores dañados.",
        recomendacion="Respalda tus datos cuanto antes y revisa el estado del disco con: "
                      "sudo smartctl -a /dev/DISCO (paquete smartmontools).",
    ),
    Regla(
        clave="disco_controlador",
        titulo="Error de comunicación con el disco",
        fuentes=frozenset({"kernel"}),
        patrones=(r"(?P<objeto>ata\d+)(?:\.\d+)?: (?:exception Emask|.*\b(?:failed command|hard resetting link|SError)\b)",
                  r"(?P<objeto>nvme\d+): (?:I/O \d+ QID \d+ timeout|controller is down|Device not ready)"),
        gravedad="alta",
        explicacion="Hubo fallas en la conexión con el disco (cable, puerto o controlador).",
        recomendacion="Revisa el cable SATA o reacomoda el disco NVMe, prueba otro puerto y "
                      "actualiza el firmware del disco y la BIOS.",
    ),
    Regla(
        clave="fs_danado",
        titulo="Sistema de archivos con errores",
        fuentes=frozenset({"kernel"}),
        patrones=(r"EXT4-fs error \(device (?P<objeto>[^)]+)\)", r"XFS \((?P<objeto>[^)]+)\):.*(?:error|corrupt)",
                  r"BTRFS (?:error|critical) \(device (?P<objeto>[^)]+)\)",
                  r"EXT4-fs \((?P<objeto>[^)]+)\): (?:Remounting filesystem read-only|error)"),
        gravedad="alta",
        explicacion="El sistema de archivos tiene datos inconsistentes; Linux puede montarlo "
                    "solo de lectura para protegerlo.",
        recomendacion="Respalda y repara con fsck desde un live USB o al arrancar "
                      "(sudo touch /forcefsck en sistemas antiguos). En XFS usa xfs_repair.",
    ),
    Regla(
        clave="smart_falla",
        titulo="Disco con alerta SMART",
        fuentes=frozenset({"smartd"}),
        patrones=(r"Device: (?P<objeto>/dev/[^\s,]+).*(?:FAILING_NOW|Prefail|SMART Failure|"
                  r"failed SMART|Currently unreadable|Offline uncorrectable)",
                  r"FAILING_NOW|SMART Failure"),
        gravedad="alta",
        explicacion="El propio disco avisa que está fallando o a punto de fallar.",
        recomendacion="Respalda tus datos hoy mismo y planea reemplazar el disco.",
    ),
    Regla(
        clave="memoria_agotada",
        titulo="Memoria agotada (OOM killer)",
        fuentes=frozenset({"kernel", "systemd-oomd"}),
        patrones=(r"Out of memory: Kill(?:ed)? process \d+ \((?P<objeto>[^)]+)\)",
                  r"Killed (?:process \d+ \()?(?P<objeto>[^\s)]+)\)? due to memory",
                  r"oom-kill:.*task=(?P<objeto>[^,\s]+)"),
        gravedad="media",
        explicacion="Se acabó la memoria y Linux cerró a la fuerza un programa para seguir funcionando.",
        recomendacion="Revisa qué programa consume más memoria (top, htop), agrega swap o "
                      "más RAM. En WSL puedes subir el límite en .wslconfig (memory=).",
    ),
    Regla(
        clave="disco_lleno",
        titulo="Disco lleno",
        patrones=(r"No space left on device",),
        gravedad="media",
        explicacion="Un programa no pudo guardar datos porque el disco (o la partición) está lleno.",
        recomendacion="Revisa el espacio con df -h y libera con: sudo apt clean, "
                      "sudo journalctl --vacuum-size=200M y borrando archivos grandes (ncdu).",
    ),
    Regla(
        clave="sobrecalentamiento",
        titulo="Sobrecalentamiento",
        fuentes=frozenset({"kernel", "thermald"}),
        patrones=(r"(?P<objeto>CPU\d+): (?:Core|Package) temperature (?:above threshold|is high)",
                  r"(?:clock|cpu clock) throttled", r"critical temperature reached",
                  r"temperature above threshold"),
        gravedad="media",
        explicacion="El procesador se calentó tanto que bajó su velocidad para protegerse.",
        recomendacion="Limpia el polvo de ventiladores y disipador, revisa que el equipo "
                      "respire bien y, si es laptop, considera cambiar la pasta térmica.",
    ),
    Regla(
        clave="actualizacion_fallida",
        titulo="Actualización fallida",
        fuentes=frozenset({"apt", "apt-get", "unattended-upgrade", "unattended-upgrades",
                           "dnf", "yum", "packagekitd", "systemd"}),
        patrones=(r"^(?P<objeto>apt-daily(?:-upgrade)?|unattended-upgrades|dnf-automatic[\w-]*|"
                  r"packagekit)\.service: Failed with result",
                  r"^(?:E:|Error:)", r"\b(?:failed to (?:fetch|download|install)|dpkg was interrupted)\b"),
        gravedad="baja",
        explicacion="El sistema no pudo descargar o instalar actualizaciones.",
        recomendacion="Corre a mano: sudo apt update && sudo apt upgrade (o sudo dnf upgrade) "
                      "y lee el error. Si la distro ya no tiene soporte, migra a una versión vigente.",
    ),
    Regla(
        clave="servicio_caido",
        titulo="Servicio caído",
        fuentes=frozenset({"systemd"}),
        patrones=(r"^(?P<objeto>[\w@.\\-]+)\.service: Failed with result",),
        gravedad="media",
        explicacion="Un servicio de systemd se detuvo con error.",
        recomendacion="Revisa por qué con: systemctl status SERVICIO y "
                      "journalctl -u SERVICIO -e. Si no lo usas, desactívalo.",
    ),
    Regla(
        clave="app_error",
        titulo="Programa cerrado por error",
        fuentes=frozenset({"kernel", "systemd-coredump"}),
        patrones=(r"(?P<objeto>[^\s\[]+)\[\d+\]: segfault at",
                  r"traps: (?P<objeto>[^\s\[]+)\[\d+\] (?:general protection|trap)",
                  r"Process \d+ \((?P<objeto>[^)]+)\) of user \d+ (?:dumped core|terminated abnormally)"),
        gravedad="media",
        explicacion="Un programa se cerró de golpe por un error interno (segfault o volcado de memoria).",
        recomendacion="Actualiza ese programa. Si se repite, revisa el volcado con coredumpctl "
                      "info PROGRAMA y busca el error en su gestor de incidencias.",
    ),
    Regla(
        clave="servicio_no_inicia",
        titulo="Servicio que no inicia",
        fuentes=frozenset({"systemd"}),
        # systemd 249+: "Failed to start nginx.service - Descripción"; antes solo la descripción
        patrones=(r"Failed to start (?P<objeto>[\w@.\-]+)\.service\b",
                  r"Failed to start (?P<objeto>.+?)\.?$"),
        gravedad="baja",
        explicacion="Un servicio de systemd falló al arrancar.",
        recomendacion="Revisa su configuración con: systemctl status SERVICIO. "
                      "Si es de un programa que ya no usas, desactívalo con systemctl disable.",
    ),
)

# Solo para eventos de linux; comprueba claves y gravedades contra padrino.nucleo.catalogo
REGLAS_SALUD = reglas_de("linux", "salud", REGLAS_SALUD)
