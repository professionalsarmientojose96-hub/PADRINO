"""Tests de los lectores de Linux, con datos sintéticos (IPs de documentación)."""

import gzip
import json
import os
import subprocess
from datetime import datetime

import pytest

from tests.linux import conftest  # noqa: F401
from padrino.linux.lectores import journald, archivos, LogSinPermiso


def entrada(**campos):
    base = {"__REALTIME_TIMESTAMP": str(int(datetime(2026, 12, 1, 8, 30, 15).timestamp() * 1e6)),
            "_HOSTNAME": "servidor-prueba", "PRIORITY": "6", "MESSAGE": "hola"}
    base.update(campos)
    return base


# --- journald --------------------------------------------------------------

@pytest.mark.parametrize("prioridad, nivel", [
    ("0", "critico"), ("2", "critico"), ("3", "error"), ("4", "advertencia"),
    ("5", "info"), ("6", "info"), ("7", "depuracion"), (None, "info"), ("x", "info"),
])
def test_prioridad_a_nivel(prioridad, nivel):
    assert journald.a_diccionario(entrada(PRIORITY=prioridad))["nivel"] == nivel


def test_entrada_normalizada():
    e = journald.a_diccionario(entrada(SYSLOG_IDENTIFIER="sshd", _SYSTEMD_UNIT="ssh.service",
                                       _PID="812", PRIORITY="3", MESSAGE="  falla  "))
    assert e["fecha"] == datetime(2026, 12, 1, 8, 30, 15)
    assert (e["fuente"], e["equipo"], e["mensaje"], e["event_id"]) == \
        ("sshd", "servidor-prueba", "falla", 0)
    assert e["plataforma"] == "linux" and e["log"] == "journal"
    assert e["campos"]["unidad"] == "ssh.service" and e["campos"]["pid"] == "812"


@pytest.mark.parametrize("campos, fuente", [
    ({"SYSLOG_IDENTIFIER": "sudo", "_SYSTEMD_UNIT": "x.service"}, "sudo"),
    ({"_TRANSPORT": "kernel"}, "kernel"),
    ({"_COMM": "cron"}, "cron"),
    ({"_SYSTEMD_UNIT": "nginx.service"}, "nginx.service"),
    ({}, "desconocido"),
])
def test_fuente(campos, fuente):
    assert journald.a_diccionario(entrada(**campos))["fuente"] == fuente


def test_mensaje_como_lista_de_bytes():
    crudo = list("contraseña".encode("utf-8")) + [0xff]   # 0xff no es UTF-8 válido
    mensaje = journald.a_diccionario(entrada(MESSAGE=crudo))["mensaje"]
    assert mensaje.startswith("contraseña")


def test_lineas_danadas_se_ignoran():
    lineas = [json.dumps(entrada(MESSAGE="uno")), "{no es json", "", json.dumps(entrada())]
    assert [e["mensaje"] for e in journald.eventos_desde_json(lineas)] == ["uno", "hola"]


def test_comando_con_filtros():
    args = journald.comando(50, datetime(2026, 12, 1, 0, 0), nivel="error", unidades=["ssh.service"])
    assert args[:6] == ["journalctl", "-o", "json", "--no-pager", "--reverse", "-n"]
    assert "2026-12-01 00:00:00" in args
    assert args[args.index("-p") + 1] == "3" and args[args.index("-u") + 1] == "ssh.service"


def _ejecutar_falso(stdout="", stderr="", codigo=0):
    def ejecutar(args, **_):
        return subprocess.CompletedProcess(args, codigo, stdout, stderr)
    return ejecutar


def test_leer_eventos_con_journalctl_simulado(monkeypatch):
    monkeypatch.setattr(journald, "disponible", lambda: True)
    salida = "\n".join(json.dumps(entrada(MESSAGE=f"m{i}")) for i in range(3))
    eventos = journald.leer_eventos(ejecutar=_ejecutar_falso(salida))
    assert [e["mensaje"] for e in eventos] == ["m0", "m1", "m2"]


def test_sin_permiso_y_sin_journalctl(monkeypatch):
    monkeypatch.setattr(journald, "disponible", lambda: True)
    with pytest.raises(LogSinPermiso):
        journald.leer_eventos(ejecutar=_ejecutar_falso(stderr="Permission denied", codigo=1))
    monkeypatch.setattr(journald, "disponible", lambda: False)
    with pytest.raises(journald.LectorNoDisponible):
        journald.leer_eventos()


# --- archivos --------------------------------------------------------------

REF = datetime(2026, 12, 3, 23, 59)


def test_linea_clasica():
    e = archivos.interpretar_linea(
        "Dec  3 23:13:48 servidor-prueba sshd[812]: Failed password for root from 203.0.113.7 "
        "port 4242 ssh2\n", "auth", REF)
    assert e["fecha"] == datetime(2026, 12, 3, 23, 13, 48)
    assert (e["fuente"], e["equipo"], e["campos"]["pid"]) == ("sshd", "servidor-prueba", "812")
    assert e["mensaje"].startswith("Failed password for root")


def test_ano_deducido_en_cambio_de_ano():
    # Un archivo modificado en enero que aún trae líneas de diciembre
    e = archivos.interpretar_linea("Dec 31 23:59:00 h cron[1]: x", "syslog", datetime(2027, 1, 2))
    assert e["fecha"].year == 2026


def test_linea_iso_y_kernel_sin_tiempo_de_arranque():
    e = archivos.interpretar_linea("2026-12-03T10:00:00.123456+00:00 h kernel: [   12.345678] "
                                   "EXT4-fs error", "kern", REF)
    assert e["fuente"] == "kernel" and e["mensaje"] == "EXT4-fs error"
    assert e["fecha"].microsecond == 0


def test_linea_desconocida():
    assert archivos.interpretar_linea("basura sin formato", "auth", REF) is None
    assert archivos.interpretar_linea("Feb 30 10:00:00 h x: y", "auth", REF) is None


def test_lee_rotados_y_gz(tmp_path):
    carpeta = tmp_path / "var" / "log"
    carpeta.mkdir(parents=True)
    (carpeta / "auth.log").write_text("Dec  3 10:00:00 h sshd[1]: nuevo\n", encoding="utf-8")
    (carpeta / "auth.log.1").write_text("Dec  2 10:00:00 h sshd[1]: ayer\n", encoding="utf-8")
    with gzip.open(carpeta / "auth.log.2.gz", "wt", encoding="utf-8") as f:
        f.write("Dec  1 10:00:00 h sshd[1]: viejo\nlinea rara\n")
    (carpeta / "auth.log.bak").write_text("Dec  3 11:00:00 h x: no\n", encoding="utf-8")
    for archivo in carpeta.iterdir():
        os.utime(archivo, (REF.timestamp(), REF.timestamp()))

    eventos = archivos.leer_eventos("auth", raiz=tmp_path)
    assert [e["mensaje"] for e in eventos] == ["nuevo", "ayer", "viejo"]
    assert len(archivos.leer_eventos("auth", maximo=1, raiz=tmp_path)) == 1
    assert [e["mensaje"] for e in archivos.leer_eventos(
        "auth", desde=datetime(2026, 12, 2), raiz=tmp_path)] == ["nuevo", "ayer"]


def test_log_inexistente_y_desconocido(tmp_path):
    assert archivos.leer_eventos("kern", raiz=tmp_path) == []
    with pytest.raises(ValueError):
        archivos.leer_eventos("otro", raiz=tmp_path)
