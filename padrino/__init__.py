"""PADRINO Core — Platform Audit, Detection & Response for Infrastructure, Nodes & Operations.

Parte abierta (licencia MIT) de PADRINO: lo que corre en cada equipo.

- `padrino.nucleo`: lo común a las dos plataformas: formato de evento, motor de reglas,
  catálogo de hallazgos, anonimización y reporte.
- `padrino.windows`: lector y reglas de Windows (de AWELA 4.0.0).
- `padrino.linux`: lectores y reglas de Linux (de AWELO 4.0.0).
- `padrino.main`: el comando `padrino`, que detecta la plataforma.
"""

__version__ = "0.2.0.dev0"
