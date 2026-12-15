"""Postura de Linux (R.5): lectores de configuración y evaluación, sin Linux.

La recolección de verdad se prueba a mano en Ubuntu (WSL) y en la CI.
"""

import copy
from datetime import date

import pytest

from padrino.linux import postura as p
from padrino.nucleo.postura import validar

HOY = date(2026, 12, 13)

SANO = {
    "root": False, "wsl": False, "gestor": "dpkg",
    "sistema": {"nombre": "Ubuntu", "version": "24.04", "compilacion": "6.8.0-50-generic",
                "edicion": "ubuntu", "tipo": ""},
    "firewall": {"ufw": True, "firewalld": False, "nft_filtra": None},
    "ultima_actualizacion": "2026-12-10",
    "automaticas": {"paquete": True, "activado": 1},
    "reinicio_pendiente": False,
    "ssh_instalado": True, "ssh": {"permitrootlogin": "no", "passwordauthentication": "no"},
    "administradores": ["soporte"],
    "cuentas": [{"nombre": "soporte", "activa": True, "ultimo_inicio": "2026-12-12T08:00:00"}],
    "cifrado": True,
    "programas": [{"nombre": "openssh-server", "version": "1:9.6p1-3ubuntu13", "editor": "Ubuntu Developers"}],
}


def con(**cambios):
    h = copy.deepcopy(SANO)
    h.update(cambios)
    return h


def estado(hechos, clave):
    [r] = [r for r in p.evaluar(hechos, HOY)["revisiones"] if r["clave"] == clave]
    return r["estado"], r["gravedad"], r["detalle"]


def test_un_servidor_sano_esta_todo_bien_y_con_textos_de_linux():
    postura = validar(p.evaluar(SANO, HOY))
    assert {r["estado"] for r in postura["revisiones"]} == {"bien"}
    assert {r["clave"] for r in postura["revisiones"]} == {
        "firewall", "actualizaciones", "actualizaciones_automaticas", "reinicio_pendiente", "ssh_root",
        "ssh_contrasenas", "administradores", "cuentas_sin_uso", "cifrado_disco", "acceso_remoto"}
    texto = " ".join(r["recomendacion"] + r["titulo"] for r in postura["revisiones"])
    assert "Seguridad de Windows" not in texto and "Windows Update" not in texto


@pytest.mark.parametrize("firewall, esperado", [
    ({"ufw": False, "firewalld": True, "nft_filtra": None}, ("bien", None)),
    ({"ufw": False, "firewalld": False, "nft_filtra": True}, ("bien", None)),
    ({"ufw": False, "firewalld": False, "nft_filtra": False}, ("riesgo", "media")),
    ({"ufw": None, "firewalld": None, "nft_filtra": None}, ("sin_revisar", None)),   # sin root no se sabe
])
def test_firewall(firewall, esperado):
    assert estado(con(firewall=firewall), "firewall")[:2] == esperado


def test_en_wsl_firewall_y_cifrado_son_de_windows():
    h = con(wsl=True, firewall={"ufw": None, "firewalld": False, "nft_filtra": None}, cifrado=None)
    assert estado(h, "firewall")[0] == estado(h, "cifrado_disco")[0] == "sin_revisar"


@pytest.mark.parametrize("fecha, esperado", [
    ("2026-12-10", ("bien", None)), ("2026-11-13", ("riesgo", "media")), ("2026-09-14", ("riesgo", "alta")),
    (None, ("sin_revisar", None)),
])
def test_actualizaciones(fecha, esperado):
    assert estado(con(ultima_actualizacion=fecha), "actualizaciones")[:2] == esperado


@pytest.mark.parametrize("automaticas, esperado", [
    ({"paquete": True, "activado": 0}, ("riesgo", "desactivadas")),
    ({"paquete": False, "activado": 1}, ("riesgo", "no está instalado el paquete que las hace")),
    ({"paquete": True, "activado": None}, ("riesgo", "desactivadas")),
])
def test_actualizaciones_automaticas(automaticas, esperado):
    e, _, detalle = estado(con(automaticas=automaticas), "actualizaciones_automaticas")
    assert (e, detalle) == esperado


def test_reinicio_pendiente():
    assert estado(con(reinicio_pendiente=True), "reinicio_pendiente")[:2] == ("riesgo", "baja")
    assert estado(con(reinicio_pendiente=None), "reinicio_pendiente")[0] == "sin_revisar"


def test_ssh_root_con_contrasena_es_alto_y_los_valores_por_omision_cuentan():
    assert estado(con(ssh={"permitrootlogin": "yes"}), "ssh_root")[:2] == ("riesgo", "alta")
    # Sin decir nada: root solo con llave (bien) y contraseñas permitidas (riesgo)
    assert estado(con(ssh={}), "ssh_root")[0] == "bien"
    assert estado(con(ssh={}), "ssh_contrasenas")[:2] == ("riesgo", "media")
    assert estado(con(ssh=None), "ssh_root")[0] == "sin_revisar"


def test_sin_servidor_ssh_no_hay_nada_que_revisar():
    claves = {r["clave"] for r in p.evaluar(con(ssh_instalado=False, ssh=None), HOY)["revisiones"]}
    assert "ssh_contrasenas" not in claves
    assert estado(con(ssh_instalado=False, ssh=None), "ssh_root")[2] == "no hay servidor SSH instalado"


def test_administradores_y_cuentas():
    assert estado(con(administradores=["a", "b", "c"]), "administradores")[:2] == ("riesgo", "media")
    cuentas = SANO["cuentas"] + [{"nombre": "exempleado", "activa": True, "ultimo_inicio": "2026-08-01T09:00:00"}]
    assert estado(con(cuentas=cuentas), "cuentas_sin_uso") == (
        "riesgo", "media", "exempleado (último inicio: 2026-08-01)")
    nunca = [{"nombre": "joseph", "activa": True, "ultimo_inicio": ""}]
    assert estado(con(cuentas=nunca), "cuentas_sin_uso")[0] == "sin_revisar"
    assert estado(con(cuentas=None), "cuentas_sin_uso")[0] == "sin_revisar"


# --- Lectores de configuración ---------------------------------------------------

class SistemaFalso:
    def __init__(self, archivos):
        self.archivos = archivos

    def leer(self, ruta):
        return self.archivos.get(ruta)

    def buscar(self, patron):
        import fnmatch
        return sorted(r for r in self.archivos if fnmatch.fnmatch(r, patron))


def test_sshd_gana_el_primer_valor_y_los_include_van_en_su_lugar():
    s = SistemaFalso({
        "/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n"
                                "PermitRootLogin yes   # este ya no cuenta\n"
                                "PasswordAuthentication yes\n"
                                "Match User invitado\n  PasswordAuthentication no\n",
        "/etc/ssh/sshd_config.d/50-cloud.conf": "PermitRootLogin prohibit-password\n",
    })
    opciones = p.sshd_opciones(s)
    assert opciones["permitrootlogin"] == "prohibit-password"     # el del Include, que va primero
    assert opciones["passwordauthentication"] == "yes"            # el Match no es global
    assert p.sshd_opciones(SistemaFalso({})) is None


def test_sshd_t_lee_la_configuracion_efectiva():
    assert p.sshd_t("port 22\npermitrootlogin without-password\npasswordauthentication no\n") == {
        "port": "22", "permitrootlogin": "without-password", "passwordauthentication": "no"}


def test_apt_desatendido_gana_el_ultimo_archivo():
    assert p.apt_desatendido(['APT::Periodic::Unattended-Upgrade "1";', 'APT::Periodic::Unattended-Upgrade "0";']) == 0
    assert p.apt_desatendido(["", None]) is None


def test_grupos_cuentas_y_os_release():
    group = "sudo:x:27:ana,soporte\nwheel:x:10:soporte\nadm:x:4:syslog,ana\n"
    assert p.miembros_admin(group) == ["ana", "soporte"]
    passwd = ("root:x:0:0::/root:/bin/bash\nana:x:1000:1000::/home/ana:/bin/bash\n"
              "servicio:x:1001:1001::/srv:/usr/sbin/nologin\nnobody:x:65534:65534::/:/usr/sbin/nologin\n")
    assert p.cuentas_humanas(passwd) == ["ana"]
    assert p.os_release('NAME="Ubuntu"\nVERSION_ID="24.04"\n# x\n') == {"NAME": "Ubuntu", "VERSION_ID": "24.04"}


@pytest.mark.parametrize("salida, esperado", [
    ("Username         Port     From             Latest\n"
     "ana              pts/0    192.0.2.10       Sun Dec 13 23:43:12 -0600 2026\n", "2026-12-13T23:43:12"),
    ("Username         Port     From             Latest\njoseph                                     **Never logged in**\n", ""),
    ("", None),
])
def test_ultimo_inicio_de_lastlog(salida, esperado):
    assert p.ultimo_inicio(salida) == esperado


def test_sshd_lo_que_va_despues_de_match_no_es_global():
    s = SistemaFalso({"/etc/ssh/sshd_config": "Port 22\nMatch Address 192.0.2.0/24\n  PermitRootLogin yes\n"})
    assert "permitrootlogin" not in p.sshd_opciones(s)


def test_en_wsl_no_se_marca_riesgo_aunque_nftables_no_bloquee():
    h = con(wsl=True, firewall={"ufw": False, "firewalld": False, "nft_filtra": False})
    assert estado(h, "firewall")[0] == "sin_revisar"


def test_acceso_remoto_sale_de_los_paquetes():
    hechos = con(programas=SANO["programas"] + [{"nombre": "rustdesk", "version": "1.4.1", "editor": "rustdesk"}])
    assert estado(hechos, "acceso_remoto") == ("riesgo", "media", "rustdesk 1.4.1: confirma quién los usa")
    assert estado(con(programas=None), "acceso_remoto")[0] == "sin_revisar"
