"""Núcleo común de PADRINO: lo que comparten Windows y Linux.

- `evento.py`: formato único de evento y conversión desde AWELA y AWELO.
- `reglas.py`: motor de reglas común (Event ID + fuente en Windows, patrones en Linux).
- `catalogo.py`: claves únicas, títulos comunes y gravedad por plataforma.
- `anonimizar.py`: oculta usuarios, equipos, IPs, SIDs y MAC con patrones de las dos plataformas.
- `reporte/`: reporte HTML con identidad de PADRINO y la plataforma de cada hallazgo.
- `analisis.py`: análisis de un equipo (hallazgos y resumen, sin eventos) para unir varios
  equipos; su formato está en docs/protocolo.md.
- `inventario.py`: software instalado (nombre, versión, editor), lo común; cada plataforma lo lee
  en su `inventario.py` (registro en Windows, dpkg o rpm en Linux).

El comando `padrino` (padrino/main.py) detecta la plataforma y usa este núcleo.
"""
