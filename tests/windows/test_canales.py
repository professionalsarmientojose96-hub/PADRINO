"""Canales modernos (R.1): el XML de EvtRender se convierte en un evento de PADRINO.

No usan pywin32: `de_xml` y `consulta_desde` son puros. La lectura de verdad se prueba a
mano en Windows (y la CI la corre en el servidor Windows).
"""

from datetime import datetime, timezone

from padrino.nucleo.reglas import evaluar
from padrino.windows import canales
from padrino.windows.reglas.seguridad import REGLAS_SEGURIDAD

# Recortado de un 1116 real; equipo, usuario y ruta sustituidos por valores de ejemplo
XML_1116 = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
<System><Provider Name='Microsoft-Windows-Windows Defender' Guid='{11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78}'/>
<EventID>1116</EventID><Version>0</Version><Level>3</Level>
<TimeCreated SystemTime='2026-06-29T01:32:02.6872040Z'/>
<Channel>Microsoft-Windows-Windows Defender/Operational</Channel><Computer>PC-EJEMPLO</Computer></System>
<EventData>
<Data Name='Product Name'>Antivirus de Microsoft Defender</Data>
<Data Name='Product Version'>4.18.26050.15</Data>
<Data Name='Detection ID'>{00000000-0000-0000-0000-000000000001}</Data>
<Data Name='Detection Time'>2026-06-29T01:32:02.655Z</Data>
<Data Name='Unused'></Data><Data Name='Unused2'></Data>
<Data Name='Threat ID'>2147718835</Data>
<Data Name='Threat Name'>Trojan:O97M/Phish</Data>
<Data Name='Severity Name'>Grave</Data>
<Data Name='Detection User'>EJEMPLO\\ana</Data>
</EventData></Event>"""


def test_de_xml_arma_el_evento_con_datos_y_campos():
    e = canales.de_xml(XML_1116, "Defender", "Defender detectó malware.")
    assert (e["log"], e["fuente"], e["event_id"], e["nivel"], e["equipo"], e["plataforma"]) == (
        "Defender", "Microsoft-Windows-Windows Defender", 1116, "advertencia", "PC-EJEMPLO", "windows")
    assert e["datos"][7] == e["campos"]["Threat Name"] == "Trojan:O97M/Phish"
    assert e["campos"]["Unused"] == "" and len(e["datos"]) == 10
    assert e["mensaje"] == "Defender detectó malware."


def test_la_hora_utc_se_pasa_a_la_hora_local_como_los_logs_clasicos():
    e = canales.de_xml(XML_1116, "Defender")
    esperada = datetime(2026, 6, 29, 1, 32, 2, tzinfo=timezone.utc).astimezone().replace(tzinfo=None)
    assert e["fecha"] == esperada


def test_sin_mensaje_se_arma_con_los_datos():
    e = canales.de_xml(XML_1116, "Defender", "")
    assert "Trojan:O97M/Phish" in e["mensaje"] and " | " in e["mensaje"]


def test_el_1116_real_dispara_amenaza_detectada_con_el_nombre_de_la_amenaza():
    [h] = evaluar([canales.de_xml(XML_1116, "Defender")], REGLAS_SEGURIDAD)
    assert h.regla.clave == "amenaza_detectada" and h.por_objeto == {"Trojan:O97M/Phish": 1}


def test_un_1116_de_otra_fuente_o_de_otro_log_no_cuenta():
    otra_fuente = canales.de_xml(XML_1116.replace("Microsoft-Windows-Windows Defender'", "OtraApp'"),
                                 "Defender")
    otro_log = canales.de_xml(XML_1116, "Application")
    assert evaluar([otra_fuente, otro_log], REGLAS_SEGURIDAD) == []


def test_consulta_desde_filtra_en_utc():
    desde = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    assert canales.consulta_desde(desde) == "*[System[TimeCreated[@SystemTime>='2026-12-01T12:00:00.000Z']]]"
    assert canales.consulta_desde(None) is None
    local = datetime(2026, 12, 1, 12, 0)   # sin zona = hora local del equipo
    utc = local.astimezone().astimezone(timezone.utc)
    assert utc.strftime("%Y-%m-%dT%H:%M:%S") in canales.consulta_desde(local)


def test_los_canales_son_de_windows():
    from padrino.nucleo.evento import plataforma_de_log

    assert all(plataforma_de_log(alias) == "windows" for alias in canales.CANALES)
