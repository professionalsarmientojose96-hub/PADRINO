"""Software instalado en Windows (tarea 2.7): las claves Uninstall del registro.

Es lo mismo que muestra "Aplicaciones instaladas" / "Programas y características":
- HKLM, vista de 64 bits y de 32 bits (WOW6432Node): lo instalado para todos;
- HKEY_USERS\\<SID>: lo instalado solo para un usuario. Sin administrador solo se ve el
  usuario actual; como administrador, los usuarios con sesión abierta o perfil cargado.

Se dejan fuera los componentes del sistema (SystemComponent = 1) y las actualizaciones
de otro programa (ParentKeyName), como hace Windows en esa lista. Solo usa winreg, de la
biblioteca estándar.
"""

from padrino.nucleo.inventario import InventarioNoDisponible, armar, programa

RUTA = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"


class Registro:
    """Acceso de solo lectura al registro local. Las pruebas usan uno falso con la misma interfaz."""

    def __init__(self):
        try:
            import winreg
        except ImportError as e:
            raise InventarioNoDisponible("el registro de Windows solo se puede leer en Windows") from e
        self._w = winreg
        self._raices = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKU": winreg.HKEY_USERS}
        self._vistas = {64: winreg.KEY_WOW64_64KEY, 32: winreg.KEY_WOW64_32KEY, 0: 0}

    def _abrir(self, raiz, ruta, vista):
        return self._w.OpenKey(self._raices[raiz], ruta, 0, self._w.KEY_READ | self._vistas[vista])

    def subclaves(self, raiz, ruta, vista=0):
        try:
            with self._abrir(raiz, ruta, vista) as clave:
                return [self._w.EnumKey(clave, i) for i in range(self._w.QueryInfoKey(clave)[0])]
        except OSError:           # no existe o sin permiso (otro usuario, sin administrador)
            return []

    def valores(self, raiz, ruta, vista=0):
        try:
            with self._abrir(raiz, ruta, vista) as clave:
                return {n: v for n, v, _ in (self._w.EnumValue(clave, i)
                                             for i in range(self._w.QueryInfoKey(clave)[1]))}
        except OSError:
            return {}


def ubicaciones(registro):
    """(raíz, ruta, vista) de cada clave Uninstall que hay que revisar."""
    yield "HKLM", RUTA, 64
    yield "HKLM", RUTA, 32
    for sid in registro.subclaves("HKU", ""):
        if sid != ".DEFAULT" and not sid.endswith("_Classes"):
            yield "HKU", f"{sid}\\{RUTA}", 0


def programa_de(valores, incluir_ocultos=False):
    """El programa de una subclave de Uninstall, o None si Windows no lo lista.

    incluir_ocultos: también los marcados SystemComponent = 1 (no salen en "Aplicaciones
    instaladas"), con la llave extra "oculto". Lo usa la postura (R.6): un programa de acceso
    remoto puede instalarse así para no verse. El inventario normal no los incluye.
    """
    if valores.get("ParentKeyName"):
        return None
    oculto = valores.get("SystemComponent") == 1
    if oculto and not incluir_ocultos:
        return None
    p = programa(valores.get("DisplayName"), valores.get("DisplayVersion"), valores.get("Publisher"))
    if p and oculto:
        p["oculto"] = True
    return p


def leer(registro=None, incluir_ocultos=False):
    registro = registro or Registro()
    programas = (programa_de(registro.valores(raiz, f"{ruta}\\{sub}", vista), incluir_ocultos)
                 for raiz, ruta, vista in ubicaciones(registro)
                 for sub in registro.subclaves(raiz, ruta, vista))
    return armar("registro", programas)
