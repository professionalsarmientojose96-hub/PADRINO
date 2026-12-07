"""Tests de la línea de comandos (sin leer los registros reales del sistema)."""

import json
from datetime import datetime, timedelta

from tests.linux import conftest  # noqa: F401
from padrino.linux import cli as main
from padrino.linux.filtros import filtrar, niveles_hasta

T0 = datetime(2026, 12, 1, 12, 0)


def _evento(fuente, nivel, mensaje, minutos=0, unidad=""):
    return {"fecha": (T0 - timedelta(minutes=minutos)).isoformat(), "plataforma": "linux",
            "log": "journal", "nivel": nivel, "fuente": fuente, "event_id": 0,
            "equipo": "servidor-prueba", "mensaje": mensaje, "campos": {"unidad": unidad}}


def _archivo(tmp_path):
    eventos = [
        _evento("sshd", "error", "Failed password for pepe from 203.0.113.9 port 22 ssh2", 1,
                "ssh.service"),
        _evento("kernel", "critico", "Kernel panic", 2),
        _evento("cron", "info", "job ok", 3, "cron.service"),
        _evento("sshd", "advertencia", "Timeout", 60 * 24 * 10, "ssh.service"),   # hace 10 días
    ]
    ruta = tmp_path / "eventos.json"
    ruta.write_text(json.dumps(eventos), encoding="utf-8")
    return ruta


def test_niveles_hasta():
    assert niveles_hasta("error") == ("critico", "error")
    assert niveles_hasta(None) is None


def test_filtros_de_linux():
    from padrino.linux.archivo import cargar_eventos
    eventos = [_evento("sshd", "error", "Failed x", unidad="ssh.service"),
               _evento("cron", "info", "ok", unidad="cron.service")]
    for e in eventos:
        e["fecha"] = T0
    assert len(filtrar(eventos, fuentes=["SSHD"])) == 1
    assert len(filtrar(eventos, unidades=["ssh"])) == 1
    assert len(filtrar(eventos, texto="failed")) == 1
    assert cargar_eventos  # importable


def test_eventos_por_defecto_errores_de_la_semana(tmp_path, capsys):
    assert main.main(["--desde-archivo", str(_archivo(tmp_path))]) == 0
    salida = capsys.readouterr().out
    assert "Kernel panic" in salida and "Failed password" in salida
    assert "job ok" not in salida and "Timeout" not in salida
    assert "2 encontrados de 3 revisados" in salida


def test_filtros_por_fuente_y_texto(tmp_path, capsys):
    main.main(["--desde-archivo", str(_archivo(tmp_path)), "--prioridad", "info",
               "--fuente", "cron", "--dias", "0"])
    salida = capsys.readouterr().out
    assert "job ok" in salida and "Kernel" not in salida


def test_exportacion_anonimizada(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    main.main(["--desde-archivo", str(_archivo(tmp_path)), "--exportar", "json"])
    [exportado] = (tmp_path / "salidas").glob("eventos_*.json")
    texto = exportado.read_text(encoding="utf-8")
    for dato in ("pepe", "203.0.113.9", "servidor-prueba", "unidad"):
        assert dato not in texto
    assert json.loads(texto)[0]["plataforma"] == "linux"


def test_fuera_de_linux_sin_archivo(monkeypatch, capsys):
    monkeypatch.setattr(main.sys, "platform", "win32")
    assert main.main([]) == 1
    assert "Usa el comando padrino" in capsys.readouterr().out
