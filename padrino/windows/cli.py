"""PADRINO Core · Windows — línea de comandos tomada de AWELA 4.0.0 (Advanced Windows Event Log Analyzer).

Comandos:
    python -m padrino.windows.cli [eventos]   Lista eventos filtrados (por defecto: errores de los últimos 7 días).
    python -m padrino.windows.cli salud       Detecta problemas conocidos del equipo (por defecto: últimos 30 días).
    python -m padrino.windows.cli seguridad   Detecta actividad sospechosa (requiere administrador; últimos 30 días).
    python -m padrino.windows.cli reporte     Reporte HTML con semáforo, gráficas y resumen ejecutivo (PDF).
    python -m padrino.windows.cli analizar    Hallazgos y resumen del equipo en JSON, sin los eventos (para la flota).

Ejemplos:
    python -m padrino.windows.cli --log System --nivel error advertencia --dias 3
    python -m padrino.windows.cli --id 41 6008 --dias 30                                       # apagados inesperados
    python -m padrino.windows.cli --exportar csv                                               # guarda en salidas/ (anonimizado)
    python -m padrino.windows.cli salud --dias 90
    python -m padrino.windows.cli seguridad --dias 7
    python -m padrino.windows.cli reporte --abrir
    python -m padrino.windows.cli reporte --desde-archivo datos/windows/eventos_ejemplo.json   # demo, sin Windows

Para leer el log Security hay que abrir la terminal como administrador.
"""

import argparse
import sys
import textwrap

LARGO_MENSAJE = 400   # caracteres que se muestran de cada mensaje en pantalla
DIAS_POR_COMANDO = {"eventos": 7, "salud": 30, "seguridad": 30, "reporte": 30, "analizar": 30}
ETIQUETA_GRAVEDAD = {"alta": "ALTA ", "media": "MEDIA", "baja": "BAJA "}


def crear_parser():
    from padrino.windows.canales import CANALES
    from padrino.windows.exportar import FORMATOS
    from padrino.nucleo import horario
    from padrino.windows.filtros import NIVELES_VALIDOS

    parser = argparse.ArgumentParser(
        prog="padrino",
        description="PADRINO en Windows (tomado de AWELA 4.0.0): revisa el Visor de eventos.",
        epilog="Para leer Security, ejecuta la terminal como administrador.",
    )
    parser.add_argument("comando", nargs="?", default="eventos",
                        choices=("eventos", "salud", "seguridad", "reporte", "analizar", "inventario", "postura"),
                        help="eventos: lista eventos filtrados (por defecto). "
                             "salud: detecta problemas conocidos del equipo. "
                             "seguridad: detecta actividad sospechosa (como administrador). "
                             "reporte: genera un reporte HTML con todo lo anterior. "
                             "analizar: guarda los hallazgos y el resumen del equipo en JSON, sin los eventos, para unirlo con otros equipos. "
                             "inventario: lista el software instalado (con --salida, a CSV o JSON). "
                             "postura: revisa cómo está el equipo hoy (antivirus, cifrado, firewall, "
                             "actualizaciones, cuentas...).")
    parser.add_argument("--log", nargs="+", default=None,
                        choices=["System", "Application", "Security", *CANALES], metavar="LOG",
                        help="Logs a revisar: System, Application, Security, Defender, Firewall, "
                             "PowerShell (eventos: los tres primeros; reporte y analizar: esos y "
                             "Defender; salud: System y Application; seguridad: Security, System "
                             "y Defender).")
    parser.add_argument("--nivel", nargs="+", default=["error"], choices=NIVELES_VALIDOS,
                        metavar="NIVEL",
                        help=f"Solo para 'eventos'. Niveles: {', '.join(NIVELES_VALIDOS)} "
                             "(por defecto: error).")
    parser.add_argument("--dias", type=int, default=None,
                        help="Revisar los últimos N días; 0 = sin límite "
                             "(por defecto: 7 en eventos, 30 en los demás).")
    parser.add_argument("--max", type=int, default=None, dest="maximo",
                        help="Máximo de eventos a leer por log (por defecto: 5000 en eventos, "
                             "20000 en los demás).")
    parser.add_argument("--id", nargs="+", type=int, dest="ids", metavar="ID",
                        help="Solo para 'eventos'. Solo estos Event IDs (por ejemplo: --id 41 6008).")
    parser.add_argument("--mostrar", type=int, default=10,
                        help="Cuántos eventos mostrar en pantalla por log (por defecto: 10).")
    parser.add_argument("--exportar", choices=FORMATOS,
                        help="Guardar los eventos encontrados en salidas/ como csv o json.")
    parser.add_argument("--sin-anonimizar", action="store_true",
                        help="Exportar o generar el reporte sin ocultar usuarios, equipos e IPs "
                             "(solo para uso local).")
    parser.add_argument("--servidor",
                        help="Equipo remoto (nombre o IP). Requiere permisos y reglas de firewall.")
    parser.add_argument("--desde-archivo", metavar="JSON",
                        help="Analizar eventos de un archivo JSON (p. ej. datos/windows/eventos_ejemplo.json "
                             "o una exportación) en lugar del Visor de eventos. Funciona sin Windows.")
    parser.add_argument("--salida", metavar="RUTA",
                        help="Solo para 'reporte', 'analizar' e 'inventario'. Dónde guardar el HTML, el JSON o el CSV "
                             "(por defecto: salidas/reporte_FECHA.html o salidas/analisis_EQUIPO_FECHA.json).")
    parser.add_argument("--abrir", action="store_true",
                        help="Solo para 'reporte'. Abrir el reporte en el navegador al terminar.")
    parser.add_argument("--anonimizar", action="store_true",
                        help="Solo para 'analizar'. Ocultar usuarios, equipos e IPs para compartirlo "
                             "fuera de la empresa (un análisis anonimizado no se puede unir con otros).")
    parser.add_argument("--postura", action="store_true",
                        help="Solo para 'analizar'. Incluir la postura del equipo (antivirus, cifrado, "
                             "firewall, actualizaciones, cuentas...).")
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
# Lectura común
# ---------------------------------------------------------------------------

def leer_logs(lector, logs, maximo, desde, servidor):
    """Lee cada log y regresa ({log: eventos o None si no se pudo}, avisos impresos)."""
    resultado = {}
    for log in logs:
        try:
            resultado[log] = lector.leer_eventos(log, maximo=maximo, desde=desde,
                                                 servidor=servidor)
        except lector.LogSinPermiso:
            print(f"  {log}: sin permiso. Abre la terminal como administrador para leerlo.")
            resultado[log] = None
        except Exception as e:  # noqa: BLE001 — p. ej. servidor remoto inaccesible
            print(f"  {log}: no se pudo leer ({e}).")
            resultado[log] = None
    return resultado


def exportar_si_se_pidio(args, eventos):
    if not args.exportar:
        return
    from padrino.windows.anonimizar import anonimizar_eventos
    from padrino.windows.exportar import exportar

    datos = eventos if args.sin_anonimizar else anonimizar_eventos(eventos)
    ruta = exportar(datos, args.exportar)
    nota = "SIN anonimizar: no lo compartas" if args.sin_anonimizar else "anonimizado"
    print(f"\nExportado ({nota}): {ruta}")


def una_linea(texto, largo=LARGO_MENSAJE):
    texto = " ".join(texto.split())
    return texto[:largo] + "…" if len(texto) > largo else texto


# ---------------------------------------------------------------------------
# Comando: eventos
# ---------------------------------------------------------------------------

def mostrar_evento(e):
    print(f"  [{e['fecha']:%Y-%m-%d %H:%M:%S}] {e['nivel'].upper():<11} "
          f"ID {e['event_id']:<5} {e['fuente']}")
    mensaje = una_linea(e["mensaje"])
    if mensaje:
        print(textwrap.indent(textwrap.fill(mensaje, width=100), "      "))


def comando_eventos(args, lector, desde):
    from padrino.windows.filtros import filtrar

    logs = args.log or ["System", "Application", "Security"]
    periodo = f"últimos {args.dias} días" if desde else "todo el historial disponible"
    print(f"Revisando {', '.join(logs)} — niveles: {', '.join(args.nivel)} — {periodo}")

    leidos = leer_logs(lector, logs, args.maximo or 5000, desde, args.servidor)
    todos, resumen = [], []
    for log in logs:
        if leidos[log] is None:
            resumen.append((log, None, None))
            continue
        encontrados = filtrar(leidos[log], niveles=args.nivel, ids=args.ids)
        resumen.append((log, len(leidos[log]), len(encontrados)))
        todos.extend(encontrados)

        print(f"\n=== {log} ===")
        if not encontrados:
            print("  Sin eventos que cumplan los filtros.")
        for e in encontrados[:args.mostrar]:
            mostrar_evento(e)
        if len(encontrados) > args.mostrar:
            print(f"  … y {len(encontrados) - args.mostrar} más "
                  f"(usa --mostrar o --exportar para verlos todos)")

    print("\n=== Resumen ===")
    for log, n_leidos, n_encontrados in resumen:
        if n_leidos is None:
            print(f"  {log:<12} no disponible")
        else:
            print(f"  {log:<12} {n_encontrados:>5} encontrados de {n_leidos} revisados")

    exportar_si_se_pidio(args, todos)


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

    rafagas = h.rafagas
    if rafagas:
        n, minutos = r.umbral
        print(f"        ¡Atención! {len(rafagas)} ráfaga(s) de {n} o más en {minutos} minutos:")
        for inicio, fin, cantidad in rafagas[-max_objetos:]:
            print(f"          {inicio:%Y-%m-%d %H:%M} a {fin:%H:%M} — {cantidad} intentos")
        if len(rafagas) > max_objetos:
            print(f"          … y {len(rafagas) - max_objetos} más antiguas")

    print(textwrap.fill(r.explicacion, width=100, initial_indent="        ",
                        subsequent_indent="        "))
    print(textwrap.fill("Qué hacer: " + r.recomendacion, width=100,
                        initial_indent="        ", subsequent_indent="        "))


def diagnosticar(args, lector, desde, titulo, reglas, logs, horario=None):
    """Lee los logs, aplica las reglas y muestra los hallazgos ordenados por gravedad.

    Con `horario` (solo seguridad) se agrega el hallazgo de actividad fuera de horario.
    """
    from padrino.nucleo.horario import con_fuera_de_horario
    from padrino.windows.reglas import GRAVEDADES, evaluar

    periodo = f"últimos {args.dias} días" if desde else "todo el historial disponible"
    print(f"PADRINO · {titulo} — {periodo}")

    leidos = leer_logs(lector, logs, args.maximo or 20000, desde, args.servidor)
    eventos = [e for lista in leidos.values() if lista for e in lista]
    revisados = ", ".join(f"{log} {len(lista)}" for log, lista in leidos.items() if lista is not None)
    print(f"Eventos revisados: {revisados or 'ninguno'}")

    hallazgos = con_fuera_de_horario(evaluar(eventos, reglas), eventos, reglas, horario, "windows")
    sin_leer = [log for log, lista in leidos.items() if lista is None]
    if not hallazgos:
        if sin_leer:
            print(f"\nSin hallazgos en lo revisado, pero faltó: {', '.join(sin_leer)}.")
        else:
            print("\nSin problemas conocidos en este periodo. El padrino está tranquilo.")
        return

    for h in hallazgos:
        mostrar_hallazgo(h)

    conteo = {g: sum(1 for h in hallazgos if h.gravedad == g) for g in GRAVEDADES}
    print("\n=== Resumen ===")
    print("  " + " · ".join(f"{n} de gravedad {g}" for g, n in conteo.items() if n))
    if sin_leer:
        print(f"  No se pudo revisar: {', '.join(sin_leer)}")

    exportar_si_se_pidio(args, [e for h in hallazgos for e in h.eventos])


def comando_salud(args, lector, desde):
    from padrino.windows.reglas.salud import REGLAS_SALUD

    diagnosticar(args, lector, desde, "Salud del sistema", REGLAS_SALUD,
                 args.log or ["System", "Application"])


# ---------------------------------------------------------------------------
# Comando: seguridad
# ---------------------------------------------------------------------------

AVISO_SIN_ADMIN = """\
+----------------------------------------------------------------------+
|  Sin permisos de administrador: no se puede leer el log Security,    |
|  donde están los inicios de sesión, cuentas nuevas y cambios de      |
|  privilegios. Solo se revisará System (servicios nuevos, logs        |
|  borrados).                                                          |
|                                                                      |
|  Para el análisis completo: clic derecho en la terminal ->           |
|  "Ejecutar como administrador" y vuelve a correr el comando.         |
+----------------------------------------------------------------------+"""


def comando_seguridad(args, lector, desde):
    from padrino.windows.reglas.seguridad import REGLAS_SEGURIDAD

    logs = args.log or ["Security", "System", "Defender"]
    logs = quitar_security_sin_admin(args, lector, logs)
    diagnosticar(args, lector, desde, "Seguridad", REGLAS_SEGURIDAD, logs,
                 horario=getattr(args, "horario", None))


def quitar_security_sin_admin(args, lector, logs):
    if "Security" in logs and not args.servidor and not lector.es_administrador():
        print(AVISO_SIN_ADMIN + "\n")
        return [log for log in logs if log != "Security"] or logs
    return logs


# ---------------------------------------------------------------------------
# Comando: reporte
# ---------------------------------------------------------------------------

def leer_y_evaluar(args, lector, desde, titulo):
    """Lo común a reporte y analizar: lee los tres logs y evalúa salud y seguridad."""
    from datetime import datetime

    from padrino.nucleo.horario import con_fuera_de_horario
    from padrino.windows.reglas import evaluar
    from padrino.windows.reglas.salud import REGLAS_SALUD
    from padrino.windows.reglas.seguridad import REGLAS_SEGURIDAD

    logs = quitar_security_sin_admin(args, lector,
                                     args.log or ["System", "Application", "Security", "Defender"])
    print(f"PADRINO · {titulo}...")
    leidos = leer_logs(lector, logs, args.maximo or 20000, desde, args.servidor)
    eventos = [e for lista in leidos.values() if lista for e in lista]
    revisados = [log for log, lista in leidos.items() if lista is not None]
    print(f"Eventos revisados: {len(eventos)} ({', '.join(revisados) or 'ninguno'})")
    return {
        "eventos": eventos,
        "salud": evaluar(eventos, REGLAS_SALUD),
        "seguridad": con_fuera_de_horario(evaluar(eventos, REGLAS_SEGURIDAD), eventos,
                                          REGLAS_SEGURIDAD, getattr(args, "horario", None), "windows"),
        "desde": desde,
        "hasta": getattr(lector, "ultima_fecha", None) or datetime.now(),
        "logs_revisados": revisados,
        "seguridad_revisada": "Security" in revisados,
    }


def comando_reporte(args, lector, desde):
    import webbrowser

    from padrino.windows.reporte import generar_html, guardar

    r = leer_y_evaluar(args, lector, desde, "Generando reporte")
    pagina = generar_html(
        r["eventos"], r["salud"], r["seguridad"],
        desde=r["desde"], hasta=r["hasta"], logs_revisados=r["logs_revisados"],
        seguridad_revisada=r["seguridad_revisada"], anonimizar=not args.sin_anonimizar,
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

def comando_analizar(args, lector, desde):
    from padrino.nucleo.analisis import construir, guardar, resumen_en_texto

    r = leer_y_evaluar(args, lector, desde, "Analizando el equipo")
    from padrino.windows.inventario import leer
    from padrino.nucleo.inventario import para_analisis

    from padrino.nucleo import postura
    from padrino.windows.postura import leer as leer_postura

    analisis = construir(**r, plataforma="windows", anonimizar=args.anonimizar,
                         inventario=para_analisis(args, leer),
                         postura=postura.para_analisis(args, leer_postura, "windows"))
    print(resumen_en_texto(analisis, guardar(analisis, args.salida)))


# ---------------------------------------------------------------------------

def main(argv=None):
    # Algunos mensajes traen caracteres que la consola no puede mostrar
    sys.stdout.reconfigure(errors="replace")

    from padrino.windows.filtros import fecha_desde_dias

    args = crear_parser().parse_args(argv)
    if args.comando == "inventario":       # no lee registros de eventos
        from padrino.windows.inventario import leer
        from padrino.nucleo.inventario import comando

        return comando(args, leer, "windows")
    if args.comando == "postura":          # tampoco: es el estado del equipo hoy
        from padrino.nucleo.postura import comando
        from padrino.windows.postura import leer

        return comando(args, leer, "windows")
    if args.dias is None:
        args.dias = DIAS_POR_COMANDO[args.comando]

    if args.desde_archivo:
        from padrino.windows.archivo import FuenteArchivo

        try:
            lector = FuenteArchivo(args.desde_archivo)
        except (OSError, ValueError, KeyError) as e:
            print(f"No se pudo leer {args.desde_archivo}: {e}")
            return 1
        args.servidor = None
        # Los días se cuentan desde el evento más reciente del archivo
        desde = lector.desde_dias(args.dias)
    else:
        try:
            from padrino.windows import lector
        except ImportError as e:
            print(f"Falta una dependencia ({e.name}). Instálala con:\n"
                  "    python -m pip install -r requirements.txt\n"
                  "Leer el Visor de eventos solo funciona en Windows; en otro sistema usa "
                  "--desde-archivo.")
            return 1
        desde = fecha_desde_dias(args.dias)

    comandos = {"eventos": comando_eventos, "salud": comando_salud,
                "seguridad": comando_seguridad, "reporte": comando_reporte,
                "analizar": comando_analizar}
    comandos[args.comando](args, lector, desde)
    return 0


if __name__ == "__main__":
    sys.exit(main())
