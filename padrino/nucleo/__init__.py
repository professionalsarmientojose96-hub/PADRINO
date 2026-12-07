"""Núcleo común de PADRINO: lo que comparten Windows y Linux.

- `evento.py`: formato único de evento y conversión desde AWELA y AWELO.
- `reglas.py`: motor de reglas común (Event ID + fuente en Windows, patrones en Linux).
- `catalogo.py`: claves únicas, títulos comunes y gravedad por plataforma.
- `anonimizar.py`: oculta usuarios, equipos, IPs, SIDs y MAC con patrones de las dos plataformas.
- `reporte/`: reporte HTML con identidad de PADRINO y la plataforma de cada hallazgo.

Fase 1 del plan: falta el comando `padrino` (1.6).
"""
