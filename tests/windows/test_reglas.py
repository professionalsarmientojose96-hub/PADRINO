from datetime import datetime, timedelta

import pytest

from tests.windows.conftest import evento
from padrino.windows.reglas import dato, evaluar, rafagas
from padrino.windows.reglas.salud import REGLAS_SALUD
from padrino.windows.reglas.seguridad import REGLAS_SEGURIDAD

AUDITORIA = "Microsoft-Windows-Security-Auditing"
T0 = datetime(2026, 12, 1, 3, 0)


def fallo(minutos, cuenta="ana", ip="203.0.113.5"):
    d = ["-"] * 21
    d[5], d[19] = cuenta, ip
    return evento(4625, AUDITORIA, log="Security", datos=d, fecha=T0 + timedelta(minutes=minutos))


@pytest.mark.parametrize("regla", REGLAS_SALUD + REGLAS_SEGURIDAD, ids=lambda r: r.clave)
def test_cada_regla_aparece_en_los_eventos_de_ejemplo(regla, eventos_ejemplo):
    catalogo = REGLAS_SALUD if regla in REGLAS_SALUD else REGLAS_SEGURIDAD
    claves = {h.regla.clave for h in evaluar(eventos_ejemplo, catalogo)}
    assert regla.clave in claves


def test_mismo_id_de_otra_fuente_no_cuenta():
    assert evaluar([evento(1001, "Otra-App")], REGLAS_SALUD) == []


def test_nivel_se_ignora_kernel_power_info():
    [h] = evaluar([evento(41, "Microsoft-Windows-Kernel-Power", nivel="info")], REGLAS_SALUD)
    assert h.regla.clave == "apagado_inesperado" and h.gravedad == "alta"


def test_hallazgos_ordenados_por_gravedad_y_cantidad():
    eventos = ([evento(1002, "Application Hang", log="Application")] * 5
               + [evento(1000, "Application Error", log="Application")] * 2
               + [evento(41, "Microsoft-Windows-Kernel-Power")])
    assert [h.gravedad for h in evaluar(eventos, REGLAS_SALUD)] == ["alta", "media", "baja"]


def test_agrupa_por_objeto_sin_distinguir_mayusculas():
    msg = "Nombre de la aplicación con errores: {}, versión: 1.0"
    eventos = [evento(1000, "Application Error", log="Application", mensaje=msg.format(n))
               for n in ("Chrome.exe", "chrome.exe", "otro.exe")]
    [h] = evaluar(eventos, REGLAS_SALUD)
    assert h.por_objeto == {"Chrome.exe": 2, "otro.exe": 1}


def test_servicio_en_ingles_y_espanol():
    es = evento(7031, "Service Control Manager", mensaje="El servicio Cola de impresión terminó inesperadamente.")
    en = evento(7031, "Service Control Manager", mensaje="The Print Spooler service terminated unexpectedly.")
    [h] = evaluar([es, en], REGLAS_SALUD)
    assert set(h.por_objeto) == {"Cola de impresión", "Print Spooler"}


def test_dato_trata_guion_como_vacio():
    e = evento(1, "x", datos=["-", " valor "])
    assert dato(e, 0) == "" and dato(e, 1) == "valor" and dato(e, 9) == ""


def test_rafagas_juntan_ventanas_encimadas_y_separan_las_lejanas():
    fechas = [T0 + timedelta(minutes=m) for m in (0, 1, 2, 3, 4, 8, 60, 61, 62, 63, 64)]
    assert rafagas(fechas, 5, 10) == [(T0, T0 + timedelta(minutes=8), 6),
                                      (T0 + timedelta(minutes=60), T0 + timedelta(minutes=64), 5)]
    assert rafagas(fechas[:4], 5, 10) == []


def test_fuerza_bruta_sube_a_gravedad_alta():
    [pocos] = evaluar([fallo(m) for m in range(4)], REGLAS_SEGURIDAD)
    assert pocos.gravedad == "baja" and not pocos.rafagas
    [muchos] = evaluar([fallo(m) for m in range(5)], REGLAS_SEGURIDAD)
    assert muchos.gravedad == "alta" and len(muchos.rafagas) == 1


def test_objeto_de_inicio_fallido_local_remoto_y_sin_nombre():
    eventos = [fallo(0, "ana", "203.0.113.5"), fallo(30, "ana", "127.0.0.1"), fallo(60, "-", "::1")]
    [h] = evaluar(eventos, REGLAS_SEGURIDAD)
    assert h.por_objeto == {"ana desde 203.0.113.5": 1, "ana (local)": 1,
                            "(cuenta sin nombre) (local)": 1}


def test_solo_inicios_remotos_tipo_10():
    def inicio(tipo):
        d = ["-"] * 20
        d[5], d[8] = "ana", tipo
        return evento(4624, AUDITORIA, log="Security", datos=d)
    hallazgos = evaluar([inicio("2"), inicio("5"), inicio("10")], REGLAS_SEGURIDAD)
    assert [(h.regla.clave, h.cantidad) for h in hallazgos] == [("inicio_remoto", 1)]


def test_grupo_administradores_solo_ese_grupo():
    admins = evento(4732, AUDITORIA, log="Security", datos=["x", "S-1-5-21-1", "Administradores", "B", "S-1-5-32-544"])
    usuarios = evento(4732, AUDITORIA, log="Security", datos=["x", "S-1-5-21-1", "Usuarios", "B", "S-1-5-32-545"])
    [h] = evaluar([admins, usuarios], REGLAS_SEGURIDAD)
    assert h.regla.clave == "admin_agregado" and h.cantidad == 1


def test_sin_datos_crudos_las_reglas_condicionales_no_disparan():
    # Una exportación no trae "datos": el 4624 no puede confirmarse como remoto
    assert evaluar([evento(4624, AUDITORIA, log="Security")], REGLAS_SEGURIDAD) == []


# --- Señales previas a un ransomware (R.3) ----------------------------------

@pytest.mark.parametrize("linea, esperado", [
    ("cmd.exe /c vssadmin.exe Delete Shadows /all /quiet", "vssadmin delete shadows"),
    (r'"C:\Windows\System32\vssadmin.exe" delete shadows /all', "vssadmin delete shadows"),
    ("vssadmin resize shadowstorage /for=c: /on=c: /maxsize=401MB", "vssadmin resize shadowstorage"),
    ("wmic shadowcopy delete", "wmic shadowcopy delete"),
    (r"C:\Windows\System32\wbadmin.exe delete backup -keepVersions:0", "wbadmin delete"),
    ("wbadmin DELETE CATALOG -quiet", "wbadmin delete"),
    ("bcdedit /set {default} recoveryenabled No", "bcdedit recoveryenabled no"),
    ("powershell Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete();}",
     "Win32_ShadowCopy (borrado)"),
    # No borran nada, o solo mencionan el programa en una ruta
    ("vssadmin list shadows", ""),
    (r"notepad.exe C:\vssadmin\delete shadows.txt", ""),
    (r"C:\Windows\System32\vssadmin.exe", ""),
    ("bcdedit /enum", ""),
])
def test_reconoce_los_comandos_que_borran_copias(linea, esperado):
    from padrino.windows.reglas.seguridad import comando_que_borra_copias

    assert comando_que_borra_copias({"datos": [], "campos": {"CommandLine": linea}}) == esperado
    assert comando_que_borra_copias({"datos": [""] * 8 + [linea]}) == esperado   # por posición


def test_copias_borradas_reporta_el_comando_generico_no_la_linea():
    d = [""] * 8 + [r"vssadmin delete shadows /all /quiet & C:\Users\ana\cifrar.exe"]
    [h] = evaluar([evento(4688, AUDITORIA, log="Security", datos=d)], REGLAS_SEGURIDAD)
    assert h.regla.clave == "copias_borradas" and h.gravedad == "alta"
    assert h.por_objeto == {"vssadmin delete shadows": 1}   # ni la ruta ni el usuario


def test_un_4688_normal_no_es_hallazgo():
    d = [""] * 8 + ["notepad.exe"]
    assert evaluar([evento(4688, AUDITORIA, log="Security", datos=d)], REGLAS_SEGURIDAD) == []
