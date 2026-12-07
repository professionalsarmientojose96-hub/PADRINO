"""Tests de las reglas de salud y de la detección de apagados inesperados.

Los mensajes imitan los reales del kernel y de systemd, con datos sintéticos.
"""

import json
from datetime import datetime, timedelta

import pytest

from tests.linux.conftest import evento
from padrino.linux import cli as main
from padrino.linux.arranques import apagados_inesperados
from padrino.linux.reglas import Regla, evaluar
from padrino.linux.reglas.salud import REGLAS_SALUD

T0 = datetime(2026, 12, 1, 12, 0)


def clave_y_objeto(fuente, mensaje):
    hallazgos = evaluar([evento(fuente, mensaje)], REGLAS_SALUD)
    if not hallazgos:
        return None, None
    [h] = hallazgos
    objetos = list(h.por_objeto)
    return h.regla.clave, (objetos[0] if objetos else None)


@pytest.mark.parametrize("fuente, mensaje, clave, objeto", [
    ("kernel", "Kernel panic - not syncing: Fatal exception", "kernel_panic", None),
    ("kernel", "BUG: unable to handle page fault for address: 0000", "kernel_panic",
     "unable to handle page fault for address: 0000"),
    ("kernel", "blk_update_request: I/O error, dev sda, sector 123456 op 0x0:(READ)",
     "disco_sector", "sda"),
    ("kernel", "Buffer I/O error on dev sdb1, logical block 42", "disco_sector", "sdb1"),
    ("kernel", "ata3.00: exception Emask 0x0 SAct 0x0 SErr 0x0 action 0x6 frozen",
     "disco_controlador", "ata3"),
    ("kernel", "nvme0: I/O 12 QID 3 timeout, aborting", "disco_controlador", "nvme0"),
    ("kernel", "EXT4-fs error (device sda2): ext4_find_entry:1455: inode #2: comm ls",
     "fs_danado", "sda2"),
    ("kernel", "EXT4-fs (sda2): Remounting filesystem read-only", "fs_danado", "sda2"),
    ("smartd", "Device: /dev/sda [SAT], FAILING_NOW Reallocated_Sector_Ct", "smart_falla", "/dev/sda"),
    ("kernel", "Out of memory: Killed process 4321 (chrome) total-vm:9GB", "memoria_agotada", "chrome"),
    ("systemd-oomd", "Killed /user.slice/app-firefox.scope due to memory pressure",
     "memoria_agotada", "/user.slice/app-firefox.scope"),
    ("postgres", "could not write file: No space left on device", "disco_lleno", None),
    ("kernel", "CPU2: Package temperature above threshold, cpu clock throttled", "sobrecalentamiento",
     "CPU2"),
    ("systemd", "apt-daily-upgrade.service: Failed with result 'exit-code'.",
     "actualizacion_fallida", "apt-daily-upgrade"),
    ("apt-get", "E: Failed to fetch http://archive.ejemplo.test/x.deb  404", "actualizacion_fallida",
     None),
    ("systemd", "nginx.service: Failed with result 'exit-code'.", "servicio_caido", "nginx"),
    ("systemd", "getty@tty1.service: Failed with result 'signal'.", "servicio_caido", "getty@tty1"),
    ("kernel", "miapp[812]: segfault at 0 ip 00005 sp 00007 error 4 in miapp", "app_error", "miapp"),
    ("systemd-coredump", "Process 812 (miapp) of user 1000 dumped core.", "app_error", "miapp"),
    ("systemd", "Failed to start A high performance web server.", "servicio_no_inicia",
     "A high performance web server"),
    ("systemd", "Failed to start systemd-binfmt.service - Set Up Additional Binary Formats.",
     "servicio_no_inicia", "systemd-binfmt"),
])
def test_reglas_reconocen_mensajes(fuente, mensaje, clave, objeto):
    assert clave_y_objeto(fuente, mensaje) == (clave, objeto)


@pytest.mark.parametrize("fuente, mensaje", [
    ("systemd", "nginx.service: Main process exited, code=exited, status=0/SUCCESS"),
    ("systemd", "Started A high performance web server."),
    ("kernel", "EXT4-fs (sda2): mounted filesystem with ordered data mode"),
    ("otro", "Kernel panic"),                       # fuente equivocada
    ("systemd", "Reached target Multi-User System."),
])
def test_mensajes_normales_no_son_hallazgos(fuente, mensaje):
    assert clave_y_objeto(fuente, mensaje) == (None, None)


def test_regla_por_patron_sin_fuente_ni_ids():
    regla = Regla(clave="x", titulo="x", gravedad="baja", explicacion="", recomendacion="",
                  patrones=(r"disco (?P<objeto>\w+) lleno",))
    [h] = evaluar([evento("cualquiera", "el disco sdz lleno")], [regla])
    assert h.por_objeto == {"sdz": 1}


# --- Apagados inesperados ---------------------------------------------------

# Las listas se escriben de la más vieja a la más reciente y se invierten al evaluar
def de_arranque(arranque, mensaje, minutos, fuente="systemd"):
    e = evento(fuente, mensaje, fecha=T0 + timedelta(minutes=minutos))
    e["campos"] = {"arranque": arranque}
    return e


def test_detecta_arranque_sin_apagado_limpio():
    eventos = [
        de_arranque("a1", "Started cron.", 0),
        de_arranque("a1", "Journal stopped", 10, "systemd-journald"),   # apagado limpio
        de_arranque("a2", "Started cron.", 20),
        de_arranque("a2", "algo normal", 30, "kernel"),                 # se cortó aquí
        de_arranque("a3", "Started cron.", 40),                         # arranque actual
    ]
    [sintetico] = apagados_inesperados(eventos[::-1])   # como journalctl --reverse
    assert sintetico["fecha"] == T0 + timedelta(minutes=30)
    assert "sin un apagado limpio" in sintetico["mensaje"] and "algo normal" in sintetico["mensaje"]
    [h] = evaluar([sintetico], REGLAS_SALUD)
    assert h.regla.clave == "apagado_inesperado" and h.gravedad == "alta"


def test_varias_sesiones_en_un_mismo_arranque_como_en_wsl():
    eventos = [
        de_arranque("vm", "Linux version 6.6", 0, "kernel"),        # preámbulo, no es sesión
        de_arranque("vm", "Journal started", 0, "systemd-journald"),
        de_arranque("vm", "Reached target poweroff.target - System Power Off.", 5),  # limpio
        de_arranque("vm", "Journal started", 10, "systemd-journald"),
        de_arranque("vm", "Started cron.", 12),                                      # se cortó
        de_arranque("vm", "Journal started", 20, "systemd-journald"),                # actual
    ]
    [sintetico] = apagados_inesperados(eventos[::-1])   # como journalctl --reverse
    assert sintetico["fecha"] == T0 + timedelta(minutes=12)


def test_sin_id_de_arranque_o_un_solo_arranque_no_hay_apagados():
    assert apagados_inesperados([evento("kernel", "x")]) == []
    assert apagados_inesperados([de_arranque("a1", "x", 0), de_arranque("a1", "y", 5)]) == []


# --- Comando salud ----------------------------------------------------------

def test_comando_salud(tmp_path, capsys):
    eventos = [
        {"fecha": (T0 - timedelta(minutes=m)).isoformat(), "plataforma": "linux", "log": "journal",
         "nivel": nivel, "fuente": fuente, "event_id": 0, "equipo": "servidor-prueba",
         "mensaje": mensaje}
        for m, (fuente, nivel, mensaje) in enumerate([
            ("systemd", "error", "awelo-prueba.service: Failed with result 'exit-code'."),
            ("systemd", "error", "awelo-prueba.service: Failed with result 'exit-code'."),
            ("kernel", "error", "Kernel panic - not syncing"),
            ("cron", "info", "job ok"),
        ])
    ]
    ruta = tmp_path / "eventos.json"
    ruta.write_text(json.dumps(eventos), encoding="utf-8")
    assert main.main(["salud", "--desde-archivo", str(ruta)]) == 0
    salida = capsys.readouterr().out
    assert salida.index("[ALTA ] Error grave del kernel") < salida.index("[MEDIA] Servicio caído")
    assert "awelo-prueba (2)" in salida and "Qué hacer:" in salida
    assert "1 de gravedad alta · 1 de gravedad media" in salida


def test_comando_salud_sin_hallazgos(tmp_path, capsys):
    ruta = tmp_path / "vacio.json"
    ruta.write_text("[]", encoding="utf-8")
    main.main(["salud", "--desde-archivo", str(ruta)])
    assert "El padrino está tranquilo" in capsys.readouterr().out
