"""Genera casos_limite_windows.json y casos_limite_linux.json: eventos SINTÉTICOS en el
borde de los umbrales de ráfaga (5 intentos fallidos en 10 minutos).

Los eventos de ejemplo solo tienen ráfagas grandes (12, 18 y 40 intentos), así que un
cambio de umbral de 5 a 6 no se notaría en ellos. Estos casos sí lo notan:

    A: 5 intentos en 9 minutos              → ráfaga (justo el umbral)
    B: 4 intentos en 3 minutos              → no es ráfaga (uno menos)
    C: 5 intentos en exactamente 10 minutos → ráfaga (el borde de la ventana cuenta)
    D: 5 intentos en 11 minutos             → no es ráfaga (se sale de la ventana)

En Linux cada caso viene de otra IP (las ráfagas se cuentan por IP); en Windows,
AWELA no agrupa por IP, así que cada caso va en otro día. IPs de documentación.
Uso: python tests/equivalencia/generar_casos_limite.py
"""

import json
from datetime import datetime, timedelta
from pathlib import Path

AQUI = Path(__file__).resolve().parent
CASOS = {                      # minutos de cada intento
    "A": (0, 2, 4, 6, 9),
    "B": (0, 1, 2, 3),
    "C": (0, 2, 5, 8, 10),
    "D": (0, 3, 6, 9, 11),
}
IPS = {"A": "203.0.113.10", "B": "203.0.113.20", "C": "198.51.100.30", "D": "198.51.100.40"}
INICIO = datetime(2026, 11, 2, 3, 0)


def windows():
    eventos = []
    for dia, (caso, minutos) in enumerate(CASOS.items()):
        for i, m in enumerate(minutos):
            datos = ["-"] * 21
            datos[5], datos[8], datos[19] = f"prueba{caso.lower()}{i}", "3", IPS[caso]
            eventos.append({
                "fecha": (INICIO + timedelta(days=dia, minutes=m)).isoformat(),
                "log": "Security", "nivel": "auditoria_fallo",
                "fuente": "Microsoft-Windows-Security-Auditing", "event_id": 4625,
                "equipo": "EQUIPO-DEMO",
                "mensaje": f"Error al iniciar sesión en una cuenta. Caso {caso}.",
                "datos": datos,
            })
    return eventos


def linux():
    eventos = []
    for caso, minutos in CASOS.items():
        for i, m in enumerate(minutos):
            eventos.append({
                "fecha": (INICIO + timedelta(minutes=m)).isoformat(),
                "plataforma": "linux", "log": "journal", "nivel": "info", "fuente": "sshd",
                "event_id": 0, "equipo": "servidor-demo",
                "mensaje": f"Failed password for invalid user prueba{caso.lower()}{i} "
                           f"from {IPS[caso]} port {40000 + i} ssh2",
                "campos": {"unidad": "ssh.service", "pid": str(1000 + i), "prioridad": 6},
            })
    return eventos


if __name__ == "__main__":
    for nombre, eventos in (("windows", windows()), ("linux", linux())):
        eventos.sort(key=lambda e: e["fecha"], reverse=True)
        ruta = AQUI / f"casos_limite_{nombre}.json"
        ruta.write_text(json.dumps(eventos, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        print(f"{ruta.name}: {len(eventos)} eventos")
