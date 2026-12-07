// AWELO — gráficas del reporte con Chart.js (cargado desde CDN).
// Sin internet, el reporte se ve completo salvo estas dos gráficas.
(function () {
  "use strict";
  var datos = JSON.parse(document.getElementById("datos-reporte").textContent);

  if (typeof Chart === "undefined") {
    document.body.classList.add("sin-chartjs");
    return;
  }

  var css = getComputedStyle(document.documentElement);
  function color(nombre) { return css.getPropertyValue(nombre).trim(); }

  Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
  Chart.defaults.color = color("--tenue");
  Chart.defaults.borderColor = color("--borde");
  Chart.defaults.animation = false;          // así también se imprime bien
  Chart.defaults.maintainAspectRatio = false;

  // Eventos por día, apilados por nivel
  new Chart(document.getElementById("grafica-dias"), {
    type: "bar",
    data: {
      labels: datos.dias,
      datasets: [
        { label: "Críticos", data: datos.series.critico, backgroundColor: color("--critico") },
        { label: "Errores", data: datos.series.error, backgroundColor: color("--alta") },
        { label: "Advertencias", data: datos.series.advertencia, backgroundColor: color("--media") }
      ]
    },
    options: {
      scales: { x: { stacked: true, grid: { display: false } }, y: { stacked: true, beginAtZero: true } },
      plugins: { legend: { position: "bottom", labels: { boxWidth: 12 } } }
    }
  });

  // Hallazgos por cantidad, coloreados por gravedad
  var colores = { alta: color("--alta"), media: color("--media"), baja: color("--baja") };
  new Chart(document.getElementById("grafica-hallazgos"), {
    type: "bar",
    data: {
      labels: datos.hallazgos.map(function (h) { return h.titulo; }),
      datasets: [{
        label: "Veces",
        data: datos.hallazgos.map(function (h) { return h.cantidad; }),
        backgroundColor: datos.hallazgos.map(function (h) { return colores[h.gravedad]; })
      }]
    },
    options: {
      indexAxis: "y",
      scales: {
        x: { beginAtZero: true },
        y: {
          grid: { display: false },
          ticks: {
            autoSkip: false,
            // Títulos largos se recortan; el completo sale en el tooltip
            callback: function (valor) {
              var t = this.getLabelForValue(valor);
              return t.length > 26 ? t.slice(0, 25) + "…" : t;
            }
          }
        }
      },
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            afterLabel: function (ctx) {
              var h = datos.hallazgos[ctx.dataIndex];
              return h.grupo + " · gravedad " + h.gravedad;
            }
          }
        }
      }
    }
  });
})();
