"""PADRINO Core · Linux — línea de comandos tomada de AWELO 4.0.0 (A Watchful Eye on Linux Operations).

Comandos:
    python3 -m padrino.linux.cli [eventos]   Lista eventos filtrados (por defecto: errores de los últimos 7 días).
    python3 -m padrino.linux.cli salud       Detecta problemas conocidos del equipo (por defecto: últimos 30 días).
    python3 -m padrino.linux.cli seguridad   Detecta actividad sospechosa (con sudo o grupo adm; últimos 30 días).
    python3 -m padrino.linux.cli reporte     Reporte HTML con semáforo, gráficas y resumen ejecutivo (PDF).
    python3 -m padrino.linux.cli analizar    Hallazgos y resumen del equipo en JSON, sin los eventos (para la flota).

Ejemplos:
    python3 -m padrino.linux.cli --dias 7                                                   # errores de la semana
    python3 -m padrino.linux.cli --prioridad advertencia --dias 1                           # advertencias o peor, último día
    python3 -m padrino.linux.cli --fuente sshd sudo --prioridad info
    python3 -m padrino.linux.cli --unidad ssh --buscar "Failed password" --prioridad info
    python3 -m padrino.linux.cli --origen archivos --log auth                               # leer /var/log/auth.log
    python3 -m padrino.linux.cli --exportar csv                                             # guarda en salidas/ (anonimizado)
    python3 -m padrino.linux.cli --desde-archivo salidas/eventos_X.json                     # reanalizar una exportación
    python3 -m padrino.linux.cli salud --dias 90
    sudo python3 -m padrino.linux.cli seguridad --dias 7
    python3 -m padrino.linux.cli reporte --abrir
    python3 -m padrino.linux.cli reporte --desde-archivo datos/linux/eventos_ejemplo.json   # demo, en cualquier sistema

Para leer todo el journal hace falta sudo o pertenecer al grupo adm o systemd-journal.
"""

import argparse
import sys
import textwrap

LARGO_MENSAJE = 400   # caracteres que se muestran de cada mensaje en pantalla
DIAS_POR_COMANDO = {"eventos": 7, "salud": 30, "seguridad": 30, "reporte": 30, "analizar": 30}
MAX_POR_COMANDO = {"eventos": 5000, "salud": 20000, "seguridad": 20000, "reporte": 20000,
                   "analizar": 20000}
ETIQUETA_GRAVEDAD = {"alta": "ALTA ", "media": "MEDIA", "baja": "BAJA "}

AVISO_SIN_PERMISOS = """\
+----------------------------------------------------------------------+
|  Sin permisos para leer todos los registros: solo verás los          |
|  mensajes de tu propio usuario, no los del sistema (sshd, sudo,      |
|  kernel, servicios).                                                 |
|                                                                      |
|  Para el análisis completo, elige una opción:                        |
|    - Ejecutar con sudo:       sudo python3 -m padrino ...            |
|    - Unirte al grupo adm:     sudo usermod -aG adm $USER             |
|      (cierra la sesión y vuelve a entrar para que aplique)           |
+----------------------------------------------------------------------+"""


def crear_parser():
    from padrino.linux.exportar import FORMATOS
    from padrino.linux.filtros import NIVELES_VALIDOS
    from padrino.linux.lectores.archivos import LOGS_DISPONIBLES
    from padrino.nucleo import horario

    parser = argparse.ArgumentParser(
        prog="padrino",
        description="PADRINO en Linux (tomado de AWELO 4.0.0): revisa journald y /var/log.",
        epilog="Para leer todo el journal: sudo, o el grupo adm / systemd-journal.",
    )
    parser.add_argument("comando", nargs="?", default="eventos",
                        choices=("eventos", "salud", "seguridad", "reporte", "analizar", "inventario", "postura"),
                        help="eventos: lista eventos filtrados (por defecto). "
                             "salud: detecta problemas conocidos del equipo. "
                             "seguridad: detecta actividad sospechosa (con sudo o grupo adm). "
                             "reporte: genera un reporte HTML con todo lo anterior. "
                             "analizar: guarda los hallazgos y el resumen del equipo en JSON, "
                             "sin los eventos, para unirlo con otros equipos. "
                             "inventario: lista el software instalado (con --salida, a CSV o JSON). "
                             "postura: revisa cómo está el equipo hoy (firewall, actualizaciones, SSH, "
                             "sudo, cuentas, cifrado).")
    parser.add_argument("--origen", choices=("auto", "journald", "archivos"), default="auto",
                        help="De dónde leer: journald (journalctl), archivos (/var/log) o "
                             "auto = journald si existe, si no los archivos (por defecto).")
    parser.add_argument("--log", nargs="+", choices=LOGS_DISPONIBLES, metavar="LOG",
                        help=f"Solo con archivos. Logs a leer: {', '.join(LOGS_DISPONIBLES)} "
                             "(por defecto: auth y syslog).")
    parser.add_argument("--prioridad", choices=NIVELES_VALIDOS, metavar="NIVEL",
                        help=f"Mostrar este nivel y los más graves: {', '.join(NIVELES_VALIDOS)} "
                             "(por defecto: error). Solo para 'eventos'. Los archivos de log no traen prioridad: "
                             "con ellos se muestran todos.")
    parser.add_argument("--fuente", nargs="+", metavar="PROGRAMA",
                        help="Solo mensajes de estos programas (p. ej. sshd sudo kernel).")
    parser.add_argument("--unidad", nargs="+", metavar="UNIDAD",
                        help="Solo estas unidades de systemd (p. ej. ssh o cron.service).")
    parser.add_argument("--buscar", metavar="TEXTO",
                        help="Solo mensajes que contengan este texto (sin distinguir mayúsculas).")
    parser.add_argument("--dias", type=int, default=None,
                        help="Revisar los últimos N días; 0 = sin límite "
                             "(por defecto: 7 en eventos, 30 en los demás).")
    parser.add_argument("--max", type=int, default=None, dest="maximo",
                        help="Máximo de eventos a leer (por defecto: 5000 en eventos, 20000 en los demás).")
    parser.add_argument("--mostrar", type=int, default=20,
                        help="Cuántos eventos mostrar en pantalla (por defecto: 20).")
    parser.add_argument("--exportar", choices=FORMATOS,
                        help="Guardar los eventos encontrados en salidas/ como csv o json.")
    parser.add_argument("--sin-anonimizar", action="store_true",
                        help="Exportar sin ocultar usuarios, equipos e IPs (solo para uso local).")
    parser.add_argument("--desde-archivo", metavar="JSON",
                        help="Analizar eventos de un archivo JSON (una exportación) en lugar de "
                             "los registros del sistema. Funciona en cualquier sistema.")
    parser.add_argument("--salida", metavar="RUTA",
                        help="Solo para 'reporte', 'analizar' e 'inventario'. Dónde guardar el HTML, el JSON o el CSV "
                             "(por defecto: salidas/reporte_FECHA.html o salidas/analisis_EQUIPO_FECHA.json).")
    parser.add_argument("--abrir", action="store_true",
                        help="Solo para 'reporte'. Abrir el reporte en el navegador al terminar.")
    parser.add_argument("--anonimizar", action="store_true",
                        help="Solo para 'analizar'. Ocultar usuarios, equipos e IPs para compartirlo "
                             "fuera de la empresa (un análisis anonimizado no se puede unir con otros).")
    parser.add_argument("--postura", action="store_true",
                        help="Solo para 'analizar'. Incluir la postura del equipo (firewall, "
                             "actualizaciones, SSH, sudo, cuentas, cifrado).")
    parser.add_argument("--inventario", action="store_true",
                        help="Solo para 'analizar'. Incluir el software instalado en el equipo "
                             "(nombre, versión y editor).")
    parser.add_argument("--respaldo", metavar="RUTA",
                        help="Solo para 'postura' y 'analizar --postura'. Carpeta donde caen los "
                             "respaldos (un NAS, un disco USB): revisa qué tan reciente es el archivo "
                             "más nuevo. Sin ella, el respaldo sale como 'sin revisar'.")
    parser.add_argument("--horario", type=horario.opcion, default=None, metavar="HORARIO",
                        help=horario.AYUDA)
    return parser


# ---------------------------------------------------------------------------
# Lectura
# ---------------------------------------------------------------------------

def leer_sistema(args, desde, nivel=None, fuentes=None, avisar=True):
    """Lee los registros de este Linux. Regresa (eventos, descripción del origen, ¿trae prioridad?).

    `nivel` se pasa a journalctl para leer solo ese nivel o más graves; salud lee
    todos porque varios problemas (segfaults, apagados limpios) llegan como info.
    `fuentes` limita journalctl a esos programas (seguridad solo necesita sshd, sudo...).
    """
    from padrino.linux.lectores import LectorNoDisponible, LogSinPermiso, archivos, journald, tiene_permisos

    if avisar and not tiene_permisos():
        print(AVISO_SIN_PERMISOS + "\n")

    origen = args.origen
    if origen == "auto":
        origen = "journald" if journald.disponible() else "archivos"

    if origen == "journald":
        try:
            eventos = journald.leer_eventos(maximo=args.maximo, desde=desde,
                                            nivel=nivel, unidades=args.unidad,
                                            identificadores=fuentes)
            return eventos, "journald", True
        except (LectorNoDisponible, LogSinPermiso, RuntimeError) as e:
            if args.origen == "journald":
                raise
            print(f"No se pudo leer journald ({e}); se usarán los archivos de /var/log.\n")

    eventos, leidos = [], []
    for log in args.log or ("auth", "syslog"):
        try:
            encontrados = archivos.leer_eventos(log, maximo=args.maximo, desde=desde)
        except LogSinPermiso:
            print(f"  {log}: sin permiso para leerlo (usa sudo o el grupo adm).")
            continue
        leidos.append(f"{log} ({len(encontrados)})")
        eventos.extend(encontrados)
    eventos.sort(key=lambda e: e["fecha"], reverse=True)
    return eventos[:args.maximo], "archivos: " + (", ".join(leidos) or "ninguno"), False


def leer_archivo(args):
    """Lee una exportación JSON. Regresa (eventos, descripción, ¿trae prioridad?, desde)."""
    from padrino.linux.archivo import FuenteArchivo

    fuente = FuenteArchivo(args.desde_archivo)
    desde = fuente.desde_dias(args.dias)   # los días cuentan desde el evento más reciente
    eventos = [e for e in fuente.eventos if desde is None or e["fecha"] >= desde]
    con_prioridad = any(e["log"] == "journal" for e in eventos)
    return eventos[:args.maximo], f"archivo {args.desde_archivo}", con_prioridad, desde


# ---------------------------------------------------------------------------
# Salida
# ---------------------------------------------------------------------------

def una_linea(texto, largo=LARGO_MENSAJE):
    texto = " ".join(texto.split())
    return texto[:largo] + "…" if len(texto) > largo else texto


def mostrar_evento(e):
    print(f"  [{e['fecha']:%Y-%m-%d %H:%M:%S}] {e['nivel'].upper():<11} {e['fuente']}")
    mensaje = una_linea(e["mensaje"])
    if mensaje:
        print(textwrap.indent(textwrap.fill(mensaje, width=100), "      "))


def exportar_si_se_pidio(args, eventos):
    if not args.exportar:
        return
    from padrino.linux.anonimizar import anonimizar_eventos
    from padrino.linux.exportar import exportar

    datos = eventos if args.sin_anonimizar else anonimizar_eventos(eventos)
    ruta = exportar(datos, args.exportar)
    nota = "SIN anonimizar: no lo compartas" if args.sin_anonimizar else "anonimizado"
    print(f"\nExportado ({nota}): {ruta}")


# ---------------------------------------------------------------------------
# Comando: eventos
# ---------------------------------------------------------------------------

def comando_eventos(args, eventos, con_prioridad, desde):
    from collections import Counter

    from padrino.linux.filtros import filtrar, niveles_hasta

    prioridad = args.prioridad or "error"
    niveles = niveles_hasta(prioridad) if con_prioridad else None
    encontrados = filtrar(eventos, niveles=niveles, desde=desde, fuentes=args.fuente,
                          unidades=args.unidad if con_prioridad else None, texto=args.buscar)

    periodo = f"últimos {args.dias} días" if desde else "todo el historial disponible"
    filtro_nivel = f"{prioridad} o más grave" if con_prioridad else "todos los niveles"
    print(f"Eventos — {filtro_nivel} — {periodo}\n")
    if not encontrados:
        print("  Sin eventos que cumplan los filtros. El padrino no vio nada raro.")
    for e in encontrados[:args.mostrar]:
        mostrar_evento(e)
    if len(encontrados) > args.mostrar:
        print(f"  … y {len(encontrados) - args.mostrar} más "
              "(usa --mostrar o --exportar para verlos todos)")

    print("\n=== Resumen ===")
    print(f"  {len(encontrados)} encontrados de {len(eventos)} revisados")
    if encontrados:
        por_nivel = Counter(e["nivel"] for e in encontrados)
        print("  Por nivel:  " + " · ".join(f"{n} {nivel}" for nivel, n in por_nivel.most_common()))
        por_fuente = Counter(e["fuente"] for e in encontrados).most_common(5)
        print("  Programas:  " + " · ".join(f"{fuente} ({n})" for fuente, n in por_fuente))

    exportar_si_se_pidio(args, encontrados)


# ---------------------------------------------------------------------------
# Comando: salud
# ---------------------------------------------------------------------------

def mostrar_hallazgo(h, max_objetos=5):
    r = h.regla
    veces = "vez" if h.cantidad == 1 else "veces"
    print(f"\n[{ETIQUETA_GRAVEDAD[h.gravedad]}] {r.titulo} — {h.cantidad} {veces}")
    if h.cantidad > 1:
        print(f"        Del {h.primero:%Y-%m-%d} al {h.ultimo:%Y-%m-%d %H:%M}")
    else:
        print(f"        El {h.ultimo:%Y-%m-%d %H:%M}")

    objetos = h.por_objeto
    if objetos:
        lista = ", ".join(f"{nombre} ({n})" for nombre, n in objetos.most_common(max_objetos))
        resto = len(objetos) - max_objetos
        if resto > 0:
            lista += f" y {resto} más"
        print(textwrap.fill(lista, width=100, initial_indent="        ",
                            subsequent_indent="        "))
    else:
        print(textwrap.fill("Ejemplo: " + una_linea(h.eventos[0]["mensaje"], 200), width=100,
                            initial_indent="        ", subsequent_indent="        "))

    mostrar_rafagas(h)
    print(textwrap.fill(r.explicacion, width=100, initial_indent="        ",
                        subsequent_indent="        "))
    print(textwrap.fill("Qué hacer: " + r.recomendacion, width=100,
                        initial_indent="        ", subsequent_indent="        "))


def mostrar_rafagas(h, max_rafagas=5):
    rafagas = h.rafagas_por_grupo
    if not rafagas:
        return
    n, minutos = h.regla.umbral
    print(f"        ¡Atención! {len(rafagas)} ráfaga(s) de {n} o más en {minutos} minutos:")
    for grupo, inicio, fin, cantidad in rafagas[-max_rafagas:]:
        origen = f" desde {grupo}" if grupo else ""
        print(f"          {inicio:%Y-%m-%d %H:%M} a {fin:%H:%M} — {cantidad} intentos{origen}")
    if len(rafagas) > max_rafagas:
        print(f"          … y {len(rafagas) - max_rafagas} más antiguas")


def diagnosticar(args, titulo, eventos, reglas, extras=(), horario=None):
    """Aplica las reglas y muestra los hallazgos ordenados por gravedad.

    `extras` son eventos sintéticos (apagados inesperados, registros borrados)
    que se evalúan junto con los demás. Con `horario` (solo seguridad) se agrega el hallazgo
    de actividad fuera de horario.
    """
    from padrino.linux.filtros import filtrar
    from padrino.nucleo.horario import con_fuera_de_horario
    from padrino.linux.reglas import GRAVEDADES, evaluar

    print(titulo)
    eventos = filtrar(eventos, fuentes=args.fuente, texto=args.buscar)
    arranques = {(e.get("campos") or {}).get("arranque") for e in eventos} - {None, ""}
    nota = f" en {len(arranques)} arranque(s)" if arranques else ""
    print(f"Eventos revisados: {len(eventos)}{nota}")

    todos = eventos + list(extras(eventos) if callable(extras) else extras)
    hallazgos = con_fuera_de_horario(evaluar(todos, reglas), todos, reglas, horario, "linux")
    if not hallazgos:
        print("\nSin hallazgos en este periodo. El padrino está tranquilo.")
        return

    for h in hallazgos:
        mostrar_hallazgo(h)

    conteo = {g: sum(1 for h in hallazgos if h.gravedad == g) for g in GRAVEDADES}
    print("\n=== Resumen ===")
    print("  " + " · ".join(f"{n} de gravedad {g}" for g, n in conteo.items() if n))

    exportar_si_se_pidio(args, [e for h in hallazgos for e in h.eventos])


def periodo_de(args, desde):
    return f"últimos {args.dias} días" if desde else "todo el historial disponible"


def comando_salud(args, eventos, con_prioridad, desde):
    from padrino.linux.arranques import apagados_inesperados
    from padrino.linux.reglas.salud import REGLAS_SALUD

    diagnosticar(args, f"Salud del sistema — {periodo_de(args, desde)}", eventos, REGLAS_SALUD,
                 extras=apagados_inesperados)


# ---------------------------------------------------------------------------
# Comando: seguridad
# ---------------------------------------------------------------------------

# Programas que escriben lo que revisan las reglas de seguridad (se le piden a journalctl)
FUENTES_SEGURIDAD = ("sshd", "sshd-session", "sudo", "su", "login", "useradd", "usermod",
                     "gpasswd", "crontab", "cron", "systemd-logind")


def comando_seguridad(args, eventos, con_prioridad, desde):
    from padrino.linux.reglas.seguridad import REGLAS_SEGURIDAD
    from padrino.linux.registros import revisar_registros

    # Los archivos de /var/log solo se comparan al leer este mismo sistema
    extras = () if args.desde_archivo else revisar_registros
    diagnosticar(args, f"Seguridad — {periodo_de(args, desde)}", eventos, REGLAS_SEGURIDAD,
                 extras=extras, horario=getattr(args, "horario", None))
    print("\nUso responsable: revisa solo equipos propios o que administres con permiso.")


# ---------------------------------------------------------------------------
# Comando: reporte
# ---------------------------------------------------------------------------

def evaluar_todo(args, eventos, desde, titulo):
    """Lo común a reporte y analizar: filtra y evalúa salud y seguridad."""
    from datetime import datetime

    from padrino.linux.arranques import apagados_inesperados
    from padrino.linux.filtros import filtrar
    from padrino.linux.lectores import tiene_permisos
    from padrino.linux.registros import revisar_registros
    from padrino.linux.reglas import evaluar
    from padrino.linux.reglas.salud import REGLAS_SALUD
    from padrino.linux.reglas.seguridad import REGLAS_SEGURIDAD
    from padrino.nucleo.horario import con_fuera_de_horario

    print(f"PADRINO · {titulo}...")
    eventos = filtrar(eventos, fuentes=args.fuente, texto=args.buscar)
    # Al leer el sistema, la autenticación se lee aparte (ver main) para que el ruido
    # de otros programas no la deje fuera del máximo de eventos
    de_seguridad = getattr(args, "eventos_seguridad", None)
    de_seguridad = eventos if de_seguridad is None else filtrar(
        de_seguridad, fuentes=args.fuente, texto=args.buscar)
    print(f"Eventos revisados: {len(eventos)}")

    salud = evaluar(eventos + apagados_inesperados(eventos), REGLAS_SALUD)
    extras = [] if args.desde_archivo else revisar_registros(de_seguridad)
    seguridad = con_fuera_de_horario(evaluar(de_seguridad + extras, REGLAS_SEGURIDAD),
                                     de_seguridad + extras, REGLAS_SEGURIDAD,
                                     getattr(args, "horario", None), "linux")
    return {
        "eventos": eventos,
        "salud": salud,
        "seguridad": seguridad,
        "desde": desde,
        "hasta": None if args.desde_archivo else datetime.now(),
        "logs_revisados": [args.origen_leido],
        "seguridad_revisada": bool(args.desde_archivo) or tiene_permisos(),
    }


def comando_reporte(args, eventos, con_prioridad, desde):
    import webbrowser

    from padrino.linux.reporte import generar_html, guardar

    r = evaluar_todo(args, eventos, desde, "Generando reporte")
    pagina = generar_html(
        r["eventos"], r["salud"], r["seguridad"], desde=r["desde"], hasta=r["hasta"],
        logs_revisados=r["logs_revisados"], seguridad_revisada=r["seguridad_revisada"],
        anonimizar=not args.sin_anonimizar,
    )
    ruta = guardar(pagina, args.salida)
    nota = "SIN anonimizar: no lo compartas" if args.sin_anonimizar else "anonimizado"
    print(f"Reporte ({nota}): {ruta}")
    print("Para el PDF / resumen ejecutivo: ábrelo y usa el botón 'Guardar PDF'.")
    if args.abrir:
        webbrowser.open(ruta.resolve().as_uri())


# ---------------------------------------------------------------------------
# Comando: analizar
# ---------------------------------------------------------------------------

def comando_analizar(args, eventos, con_prioridad, desde):
    from padrino.nucleo.analisis import construir, guardar, resumen_en_texto

    r = evaluar_todo(args, eventos, desde, "Analizando el equipo")
    from padrino.linux.inventario import leer
    from padrino.nucleo.inventario import para_analisis

    from padrino.linux.postura import leer as leer_postura
    from padrino.nucleo import postura

    analisis = construir(**r, plataforma="linux", anonimizar=args.anonimizar,
                         inventario=para_analisis(args, leer),
                         postura=postura.para_analisis(args, leer_postura, "linux"))
    print(resumen_en_texto(analisis, guardar(analisis, args.salida)))


# ---------------------------------------------------------------------------

def main(argv=None):
    # Algunos mensajes traen caracteres que la consola no puede mostrar
    sys.stdout.reconfigure(errors="replace")

    from padrino.linux.filtros import fecha_desde_dias

    args = crear_parser().parse_args(argv)
    if args.comando == "inventario":       # no lee registros de eventos
        from padrino.linux.inventario import leer
        from padrino.nucleo.inventario import comando

        return comando(args, leer, "linux")
    if args.comando == "postura":          # tampoco: es el estado del equipo hoy
        from padrino.linux.postura import leer
        from padrino.nucleo.postura import comando

        return comando(args, leer, "linux")
    if args.dias is None:
        args.dias = DIAS_POR_COMANDO[args.comando]
    if args.maximo is None:
        args.maximo = MAX_POR_COMANDO[args.comando]

    if args.desde_archivo:
        try:
            eventos, origen, con_prioridad, desde = leer_archivo(args)
        except (OSError, ValueError, KeyError) as e:
            print(f"No se pudo leer {args.desde_archivo}: {e}")
            return 1
    elif not sys.platform.startswith("linux"):
        print("Estas son las opciones de Linux y este sistema no lo es.\n"
              "  - Usa el comando padrino: detecta la plataforma solo.\n"
              "  - O analiza una exportación hecha en Linux: padrino --desde-archivo ARCHIVO.json")
        return 1
    else:
        desde = fecha_desde_dias(args.dias)
        try:
            nivel = (args.prioridad or "error") if args.comando == "eventos" else None
            fuentes = FUENTES_SEGURIDAD if args.comando == "seguridad" else None
            eventos, origen, con_prioridad = leer_sistema(args, desde, nivel, fuentes)
            if args.comando in ("reporte", "analizar"):
                args.eventos_seguridad = leer_sistema(args, desde, None, FUENTES_SEGURIDAD,
                                                      avisar=False)[0]
        except Exception as e:  # noqa: BLE001 — journald elegido a mano y no disponible
            print(f"No se pudieron leer los registros: {e}")
            return 1

    print(f"PADRINO · Origen: {origen}")
    args.origen_leido = origen
    comandos = {"eventos": comando_eventos, "salud": comando_salud,
                "seguridad": comando_seguridad, "reporte": comando_reporte,
                "analizar": comando_analizar}
    comandos[args.comando](args, eventos, con_prioridad, desde)
    return 0


if __name__ == "__main__":
    sys.exit(main())
