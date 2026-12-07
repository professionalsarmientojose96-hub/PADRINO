from tests.windows.conftest import EJEMPLO, evento
from padrino.windows.reglas import evaluar
from padrino.windows.reglas.salud import REGLAS_SALUD
from padrino.windows.reglas.seguridad import REGLAS_SEGURIDAD
from padrino.windows.reporte import generar_html

from padrino.windows import cli as main

AUDITORIA = "Microsoft-Windows-Security-Auditing"


def reporte(eventos, **kw):
    return generar_html(eventos, evaluar(eventos, REGLAS_SALUD),
                        evaluar(eventos, REGLAS_SEGURIDAD), **kw)


def test_reporte_de_ejemplo_completo(eventos_ejemplo):
    pagina = reporte(eventos_ejemplo, logs_revisados=["System", "Application", "Security"],
                     anonimizar=False)
    assert pagina.startswith("<!DOCTYPE html>")
    assert "{{" not in pagina                       # no quedó ningún hueco de la plantilla
    assert 'class="semaforo rojo"' in pagina
    assert "Resumen ejecutivo" in pagina and "Posible ataque de fuerza bruta" in pagina
    assert "chart.js" in pagina and 'id="datos-reporte"' in pagina


def test_semaforo_verde_sin_hallazgos():
    pagina = reporte([evento(7036, "Service Control Manager")])
    assert 'class="semaforo verde"' in pagina and "El padrino está tranquilo" in pagina


def test_texto_de_eventos_se_escapa():
    # Un atacante controla el nombre de cuenta de un inicio fallido remoto
    d = ["-"] * 21
    d[5], d[19] = "<script>alert(1)</script>", "203.0.113.9"
    pagina = reporte([evento(4625, AUDITORIA, log="Security", datos=d)], anonimizar=False)
    assert "<script>alert(1)</script>" not in pagina
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in pagina


def test_reporte_anonimizado_oculta_equipo_e_ip():
    d = ["-"] * 21
    d[5], d[19] = "ana", "203.0.113.9"
    pagina = reporte([evento(4625, AUDITORIA, log="Security", datos=d, equipo="PC-SECRETA")])
    assert "PC-SECRETA" not in pagina and "203.0.113.9" not in pagina
    assert "EQUIPO_1" in pagina


def test_aviso_cuando_no_se_reviso_security():
    pagina = reporte([evento(7036, "Service Control Manager")], seguridad_revisada=False)
    assert "No se pudo leer el log <strong>Security</strong>" in pagina
    assert "log Security no revisado (falta admin)" in pagina
    assert "<code>sudo</code>" not in pagina                     # el aviso de Linux no sale


def test_main_reporte_desde_archivo(tmp_path):
    salida = tmp_path / "reporte.html"
    assert main.main(["reporte", "--desde-archivo", str(EJEMPLO), "--salida", str(salida)]) == 0
    pagina = salida.read_text(encoding="utf-8")
    assert "<title>PADRINO · Reporte de EQUIPO_1</title>" in pagina        # anonimizado
    assert '<span class="plataforma windows">Windows</span>' in pagina
    assert "Errores, advertencias y fallos de auditoría por día" in pagina
    assert '"nombre": "Críticos"' not in pagina                         # Windows no tiene críticos


def test_main_salud_y_seguridad_desde_archivo(capsys):
    assert main.main(["salud", "--desde-archivo", str(EJEMPLO)]) == 0
    assert "Pantallazo azul" in capsys.readouterr().out
    assert main.main(["seguridad", "--desde-archivo", str(EJEMPLO)]) == 0
    assert "ráfaga" in capsys.readouterr().out


def test_main_archivo_inexistente(capsys):
    assert main.main(["salud", "--desde-archivo", "no_existe.json"]) == 1
