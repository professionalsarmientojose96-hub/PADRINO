"""Foto de lo que produce un analizador con los eventos de ejemplo.

La misma función sirve para AWELA 4.0.0, AWELO 4.0.0 y PADRINO: recibe sus
módulos (cargar, evaluar, reglas, anonimizador) y regresa un diccionario que se
puede guardar en JSON y comparar. Solo usa lo que las tres versiones tienen en
común, para no favorecer a ninguna.

Qué se guarda:
- salud y seguridad: cada hallazgo con clave, título, textos, gravedad,
  cantidad, primera y última fecha, objetos y ráfagas (con su grupo);
- anonimización: el equipo y el mensaje de cada evento anonimizado, como
  huella SHA-256 (el texto completo pesaría cientos de KB).
"""

import hashlib
import json

USUARIOS = ["pepe"]          # usuario y equipo "actuales" fijos, para que la foto no dependa
EQUIPOS = ["PC-PEPE"]        # de la máquina donde corre


def _hallazgo(h):
    if hasattr(h, "rafagas_por_grupo"):
        rafagas = [[g, a.isoformat(), b.isoformat(), n] for g, a, b, n in h.rafagas_por_grupo]
    else:                                      # AWELA no agrupa las ráfagas
        rafagas = [["", a.isoformat(), b.isoformat(), n] for a, b, n in h.rafagas]
    r = h.regla
    return {
        "clave": r.clave, "titulo": r.titulo, "explicacion": r.explicacion,
        "recomendacion": r.recomendacion, "gravedad": h.gravedad, "cantidad": h.cantidad,
        "primero": h.primero.isoformat(), "ultimo": h.ultimo.isoformat(),
        "objetos": sorted([o, n] for o, n in h.por_objeto.items()),
        "rafagas": rafagas,
    }


def foto(ruta, cargar, evaluar, reglas_salud, reglas_seguridad, anonimizador, extras_salud=None):
    """Hallazgos y anonimización de los eventos de `ruta` con un analizador dado."""
    eventos = cargar(ruta)
    salud = eventos + (list(extras_salud(eventos)) if extras_salud else [])
    anon = anonimizador(usuarios=USUARIOS, equipos=EQUIPOS)
    anonimizados = [[a.get("equipo", ""), a.get("mensaje", "")] for a in (anon.evento(e) for e in eventos)]
    texto = json.dumps(anonimizados, ensure_ascii=False).encode("utf-8")
    return {
        "eventos": len(eventos),
        "salud": [_hallazgo(h) for h in evaluar(salud, reglas_salud)],
        "seguridad": [_hallazgo(h) for h in evaluar(eventos, reglas_seguridad)],
        "anonimizacion_sha256": hashlib.sha256(texto).hexdigest(),
    }
