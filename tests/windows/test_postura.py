"""Postura de Windows (R.4): de los hechos a las revisiones, sin Windows.

`evaluar` es pura: cada prueba parte de los hechos de un equipo sano y cambia uno.
La recolección de verdad se prueba a mano en Windows (con y sin administrador).
"""

import copy
from datetime import date

import pytest

from padrino.nucleo.postura import CATALOGO, riesgos, validar
from padrino.windows import postura as p

HOY = date(2026, 12, 13)

SANO = {
    "admin": True,
    "sistema": {"nombre": "Windows 10 Pro", "version": "22H2", "compilacion": "19045.7807",
                "edicion": "Professional", "tipo": "Client"},
    "defender": {"activo": True, "tiempo_real": True, "firmas_dias": 0, "alteraciones": True, "modo": "Normal"},
    "antivirus": [{"nombre": "Windows Defender", "estado": 0x61100}],
    "bitlocker_shell": 1, "bitlocker_wmi": 1,
    "firewall": {"dominio": 1, "privado": 1, "publico": 1},
    "rdp_denegado": 1, "rdp_nla": 1,
    "smb1_servidor": None, "smb1_cliente": None,
    "uac": 1, "linea_comandos": 1,
    "ultima_actualizacion": "2026-12-03",
    "administradores": ["PC\\Administrador", "PC\\soporte"],
    "cuentas": [{"nombre": "Administrador", "activa": False, "ultimo_inicio": None},
                {"nombre": "soporte", "activa": True, "ultimo_inicio": "2026-12-10T09:00:00"},
                {"nombre": "ana", "activa": True, "ultimo_inicio": "2026-12-12T08:30:00"}],
    "auditoria": {guid: (True, True) for guid in p.AUDITORIA_NECESARIA},
    "programas": [{"nombre": "Microsoft Edge", "version": "143.0", "editor": "Microsoft Corporation"}],
}


def con(**cambios):
    hechos = copy.deepcopy(SANO)
    hechos.update(cambios)
    return hechos


def estado(hechos, clave):
    [r] = [r for r in p.evaluar(hechos, HOY)["revisiones"] if r["clave"] == clave]
    return r["estado"], r["gravedad"], r["detalle"]


def test_un_equipo_sano_no_tiene_riesgos_ni_pendientes():
    postura = validar(p.evaluar(SANO, HOY))
    assert {r["estado"] for r in postura["revisiones"]} == {"bien"}
    solo_linux = {"actualizaciones_automaticas", "reinicio_pendiente", "ssh_root", "ssh_contrasenas"}
    # el respaldo no sale de los hechos del equipo: lo agrega con_respaldo (--respaldo RUTA)
    assert {r["clave"] for r in postura["revisiones"]} == set(CATALOGO) - solo_linux - {"respaldo"}
    assert riesgos(postura) == {"alta": 0, "media": 0, "baja": 0}


def test_los_riesgos_van_primero_y_lo_que_esta_bien_al_final():
    hechos = con(uac=0, rdp_denegado=0, ultima_actualizacion=None,
                 defender={**SANO["defender"], "alteraciones": False})
    estados = [(r["estado"], r["gravedad"]) for r in p.evaluar(hechos, HOY)["revisiones"]]
    assert estados[:4] == [("riesgo", "alta"), ("riesgo", "media"), ("riesgo", "baja"), ("sin_revisar", None)]
    assert all(e == ("bien", None) for e in estados[4:])


# --- Antivirus -----------------------------------------------------------------

def test_defender_sin_tiempo_real_es_riesgo_alto():
    hechos = con(defender={**SANO["defender"], "tiempo_real": False})
    assert estado(hechos, "antivirus") == ("riesgo", "alta", "Microsoft Defender sin protección en tiempo real")


def test_otra_marca_encendida_cuenta_aunque_defender_este_en_modo_pasivo():
    hechos = con(defender={**SANO["defender"], "tiempo_real": False, "modo": "Passive Mode"},
                 antivirus=[{"nombre": "Windows Defender", "estado": 0x60100},
                            {"nombre": "Antivirus Ejemplo", "estado": 0x41000}])
    assert estado(hechos, "antivirus") == ("bien", None, "Antivirus Ejemplo")
    assert estado(hechos, "antivirus_firmas")[0] == "bien"
    claves = {r["clave"] for r in p.evaluar(hechos, HOY)["revisiones"]}
    assert "antivirus_alteraciones" not in claves      # es de Defender, que no es el principal


def test_otra_marca_con_firmas_viejas():
    hechos = con(defender=None, antivirus=[{"nombre": "Antivirus Ejemplo", "estado": 0x41010}])
    assert estado(hechos, "antivirus_firmas") == ("riesgo", "media", "Antivirus Ejemplo: desactualizado")


def test_ningun_antivirus_encendido():
    hechos = con(defender={**SANO["defender"], "activo": False, "tiempo_real": False},
                 antivirus=[{"nombre": "Antivirus Ejemplo", "estado": 0x40000}])
    assert estado(hechos, "antivirus") == ("riesgo", "alta", "ningún antivirus encendido")


def test_sin_poder_consultar_el_antivirus_no_es_bien():
    assert estado(con(defender=None, antivirus=None), "antivirus")[0] == "sin_revisar"


@pytest.mark.parametrize("dias, esperado", [(0, "bien"), (7, "bien"), (8, "riesgo")])
def test_firmas_de_mas_de_una_semana(dias, esperado):
    assert estado(con(defender={**SANO["defender"], "firmas_dias": dias}), "antivirus_firmas")[0] == esperado


# --- Cifrado, firewall, RDP, SMBv1, UAC ----------------------------------------

@pytest.mark.parametrize("wmi, shell, edicion, esperado", [
    (1, None, "Professional", "bien"),
    (0, 1, "Professional", "riesgo"),          # WMI (como administrador) manda
    (None, 2, "Professional", "riesgo"),
    (None, 0, "CoreSingleLanguage", "sin_revisar"),
    (None, None, "Professional", "sin_revisar"),
    (2, None, "Professional", "sin_revisar"),  # 2 = desconocida
])
def test_cifrado(wmi, shell, edicion, esperado):
    hechos = con(bitlocker_wmi=wmi, bitlocker_shell=shell, sistema={**SANO["sistema"], "edicion": edicion})
    assert estado(hechos, "cifrado_disco")[0] == esperado


def test_firewall_apagado_en_publico_es_alto_y_en_privado_medio():
    assert estado(con(firewall={"dominio": 1, "privado": 1, "publico": 0}), "firewall")[:2] == ("riesgo", "alta")
    assert estado(con(firewall={"dominio": 1, "privado": 0, "publico": 1}), "firewall") == (
        "riesgo", "media", "apagado en el perfil privado")
    assert estado(con(firewall={"dominio": None, "privado": None, "publico": None}), "firewall")[0] == "sin_revisar"


@pytest.mark.parametrize("denegado, nla, esperado", [
    (1, 0, ("bien", None)), (0, 1, ("riesgo", "media")), (0, 0, ("riesgo", "alta")), (None, None, ("sin_revisar", None)),
])
def test_escritorio_remoto(denegado, nla, esperado):
    assert estado(con(rdp_denegado=denegado, rdp_nla=nla), "escritorio_remoto")[:2] == esperado


@pytest.mark.parametrize("servidor, cliente, esperado", [
    (None, None, "bien"), (0, 4, "bien"), (1, None, "riesgo"), (None, 3, "riesgo"),
])
def test_smb1(servidor, cliente, esperado):
    assert estado(con(smb1_servidor=servidor, smb1_cliente=cliente), "smb1")[0] == esperado


def test_uac():
    assert estado(con(uac=0), "uac")[:2] == ("riesgo", "alta")
    assert estado(con(uac=None), "uac")[0] == "sin_revisar"


# --- Actualizaciones, administradores, cuentas ----------------------------------

@pytest.mark.parametrize("fecha, esperado", [
    ("2026-12-03", ("bien", None)), ("2026-10-29", ("riesgo", "media")),   # 45 días
    ("2026-09-14", ("riesgo", "alta")), (None, ("sin_revisar", None)),     # 90 días
])
def test_actualizaciones(fecha, esperado):
    assert estado(con(ultima_actualizacion=fecha), "actualizaciones")[:2] == esperado


def test_administradores_cuenta_solo_los_activos():
    assert estado(SANO, "administradores") == ("bien", None, "1 activo: soporte (1 deshabilitado)")
    muchos = con(administradores=["PC\\soporte", "PC\\ana", "PC\\luis", "DOMINIO\\ti"])
    assert estado(muchos, "administradores")[:2] == ("riesgo", "media")
    assert estado(con(administradores=None), "administradores")[0] == "sin_revisar"


def test_cuenta_activa_sin_usarse_en_30_dias():
    cuentas = SANO["cuentas"] + [{"nombre": "exempleado", "activa": True, "ultimo_inicio": "2026-09-01T10:00:00"},
                                 {"nombre": "viejo", "activa": False, "ultimo_inicio": "2025-01-01T10:00:00"}]
    assert estado(con(cuentas=cuentas), "cuentas_sin_uso") == (
        "riesgo", "media", "exempleado (último inicio: 2026-09-01)")


def test_sin_fechas_de_inicio_no_se_da_por_buena():
    cuentas = [{"nombre": "ana", "activa": True, "ultimo_inicio": None}]
    assert estado(con(cuentas=cuentas), "cuentas_sin_uso")[0] == "sin_revisar"


# --- Auditoría -----------------------------------------------------------------

def test_auditoria_sin_administrador_queda_sin_revisar():
    assert estado(con(admin=False, auditoria=None), "auditoria")[0] == "sin_revisar"


def test_auditoria_incompleta_dice_que_falta():
    auditoria = dict(SANO["auditoria"])
    auditoria["{0CCE9215-69AE-11D9-BED3-505054503030}"] = (True, False)    # inicio de sesión sin error
    estado_, gravedad, detalle = estado(con(auditoria=auditoria, linea_comandos=None), "auditoria")
    assert (estado_, gravedad) == ("riesgo", "media")
    assert detalle == "falta: inicio de sesión, línea de comandos en la creación de procesos"


CSV_INGLES = """Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting
PC,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,
PC,System,Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},No Auditing,
PC,System,User Account Management,{0CCE9235-69AE-11D9-BED3-505054503030},Success,
"""
# Copiados de un Windows 10 en español (2026-12-13), con el nombre del equipo cambiado
CSV_ESPANOL = """Nombre de equipo, destino de directiva, subcategoría, GUID de subcategoría, configuración de inclusión, configuración de exclusión
PC,Sistema,Inicio de sesión,{0CCE9215-69AE-11D9-BED3-505054503030},Aciertos y errores,
PC,Sistema,Creación del proceso,{0CCE922B-69AE-11D9-BED3-505054503030},Sin auditoría,
PC,Sistema,Administración de cuentas de usuario,{0CCE9235-69AE-11D9-BED3-505054503030},Aciertos,
"""
# /backup: lo que usa recolectar; el último campo es el valor como número
CSV_BACKUP = """Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
PC,Sistema,Inicio de sesión,{0CCE9215-69AE-11D9-BED3-505054503030},Aciertos y errores,,3
PC,Sistema,Creación del proceso,{0CCE922B-69AE-11D9-BED3-505054503030},Sin auditoría,,0
PC,Sistema,Administración de cuentas de usuario,{0CCE9235-69AE-11D9-BED3-505054503030},Aciertos,,1
"""


@pytest.mark.parametrize("texto", [CSV_INGLES, CSV_ESPANOL, CSV_BACKUP], ids=["ingles", "espanol", "backup"])
def test_auditoria_de_lee_auditpol_en_ingles_y_espanol(texto):
    assert p.auditoria_de(texto) == {
        "{0CCE9215-69AE-11D9-BED3-505054503030}": (True, True),
        "{0CCE922B-69AE-11D9-BED3-505054503030}": (False, False),
        "{0CCE9235-69AE-11D9-BED3-505054503030}": (True, False),
    }


def test_auditoria_de_sin_salida_o_irreconocible_es_none():
    assert p.auditoria_de(None) is None and p.auditoria_de("Error 0x00000522") is None


# --- Sistema y recolección -------------------------------------------------------

@pytest.mark.parametrize("nombre, compilacion, esperado", [
    ("Windows 10 Pro", "19045.7807", "Windows 10 Pro"),
    ("Windows 10 Pro", "26100.2605", "Windows 11 Pro"),        # Windows 11 dice "10" en ProductName
    ("Windows Server 2022 Standard", "20348.1", "Windows Server 2022 Standard"),
])
def test_nombre_del_sistema(nombre, compilacion, esperado):
    assert p.nombre_del_sistema({"nombre": nombre, "compilacion": compilacion}) == esperado


class RegistroFalso:
    def __init__(self, valores):
        self.valores = valores

    def valor(self, ruta, nombre):
        return self.valores.get((ruta, nombre))


def test_recolectar_usa_la_directiva_de_grupo_antes_que_el_valor_local():
    valores = {
        (p._FIREWALL_LOCAL.format("Public"), "EnableFirewall"): 1,
        (p._FIREWALL_DIRECTIVA.format("Public"), "EnableFirewall"): 0,     # la directiva lo apaga
        (p._FIREWALL_LOCAL.format("Domain"), "EnableFirewall"): 1,
        (p._TS_LOCAL, "fDenyTSConnections"): 1,
        (p._RUTA_VERSION, "ProductName"): "Windows 10 Pro",
        (p._RUTA_VERSION, "CurrentBuild"): "19045", (p._RUTA_VERSION, "UBR"): 7807,
    }
    hechos = p.recolectar(RegistroFalso(valores), powershell=lambda admin: {}, admin=False,
                          inventario=lambda: None)
    assert hechos["firewall"] == {"dominio": 1, "privado": None, "publico": 0}
    assert hechos["rdp_denegado"] == 1 and hechos["sistema"]["compilacion"] == "19045.7807"
    assert hechos["auditoria"] is None and hechos["defender"] is None
    postura = validar(p.evaluar(hechos, HOY))     # sin PowerShell: todo lo suyo sin revisar
    sin_revisar = {r["clave"] for r in postura["revisiones"] if r["estado"] == "sin_revisar"}
    assert {"antivirus", "actualizaciones", "administradores", "cuentas_sin_uso", "auditoria",
            "acceso_remoto"} <= sin_revisar


def test_en_backup_manda_el_numero_aunque_el_texto_diga_otra_cosa():
    """El número no depende del idioma: un texto desconocido no lo cambia."""
    texto = "PC,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Erfolg und Fehler,,2\n"
    assert p.auditoria_de(texto) == {"{0CCE9215-69AE-11D9-BED3-505054503030}": (False, True)}


def test_auditoria_de_algo_que_no_es_texto_es_none():
    """PowerShell 5.1 puede mandar un objeto en lugar del texto: no debe tronar la postura."""
    assert p.auditoria_de({"value": "PC,...", "PSPath": r"C:\x.csv"}) is None


def test_acceso_remoto_sale_del_inventario():
    hechos = con(programas=SANO["programas"] + [{"nombre": "AnyDesk", "version": "9.0.5",
                                                  "editor": "AnyDesk Software GmbH"}])
    assert estado(hechos, "acceso_remoto") == ("riesgo", "media", "AnyDesk 9.0.5: confirma quién los usa")
    assert estado(con(programas=None), "acceso_remoto")[0] == "sin_revisar"


def test_la_postura_pide_el_inventario_con_lo_oculto(monkeypatch):
    from padrino.windows import inventario

    pedido = {}
    monkeypatch.setattr(inventario, "leer", lambda **kw: pedido.update(kw) or {"programas": []})
    p._leer_inventario()
    assert pedido == {"incluir_ocultos": True}
