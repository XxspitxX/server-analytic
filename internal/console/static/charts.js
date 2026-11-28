// Gráficas SVG enlazadas a los filtros: pulsar una barra agrega ese valor como filtro (FR-012).
"use strict";
var SACharts = (function () {
  var el = SA.el, svg = SA.svg;

  function count(rows, key) {
    var m = {};
    rows.forEach(function (r) { var v = key(r); if (v !== undefined && v !== null && v !== "") { m[v] = (m[v] || 0) + 1; } });
    return Object.keys(m).map(function (k) { return { k: k, n: m[k] }; }).sort(function (a, b) { return b.n - a.n; });
  }

  // bars dibuja barras horizontales. items: [{k, n, label, cls}], onPick(k).
  function bars(title, items, onPick, empty) {
    var box = el("div", { class: "chart" }, el("h3", { text: title }));
    if (!items.length) { box.appendChild(el("p", { class: "muted small", text: empty || "Sin datos con los filtros actuales." })); return box; }
    var max = Math.max.apply(null, items.map(function (i) { return i.n; }));
    var rowH = 22, w = 320, labelW = 130, h = items.length * rowH + 4;
    var s = svg("svg", { viewBox: "0 0 " + w + " " + h, role: "img", "aria-label": title }, svg("title", { text: title }));
    items.forEach(function (it, i) {
      var bw = Math.max(2, Math.round((w - labelW - 50) * it.n / max));
      var y = i * rowH + 2;
      var label = it.label || it.k;
      if (label.length > 22) { label = "…" + label.slice(-21); }
      var g = svg("g", { class: "bar", tabindex: "0", role: "button", "aria-label": (it.label || it.k) + ": " + it.n,
        onclick: function () { onPick(it.k); }, onkeydown: function (e) { if (e.key === "Enter") { onPick(it.k); } } },
        svg("title", { text: (it.label || it.k) + ": " + it.n }),
        svg("text", { x: labelW - 6, y: y + 14, "text-anchor": "end", text: label }),
        svg("rect", { x: labelW, y: y + 3, width: bw, height: rowH - 8, rx: 3, class: it.cls || "fill-accent" }),
        svg("text", { x: labelW + bw + 4, y: y + 14, text: String(it.n) }));
      s.appendChild(g);
    });
    box.appendChild(s);
    return box;
  }

  function donut(title, items, onPick) {
    var box = el("div", { class: "chart" }, el("h3", { text: title }));
    var total = items.reduce(function (a, b) { return a + b.n; }, 0);
    if (!total) { box.appendChild(el("p", { class: "muted small", text: "No hay soluciones para estos hallazgos." })); return box; }
    var s = svg("svg", { viewBox: "0 0 320 140", role: "img", "aria-label": title }, svg("title", { text: title }));
    var cx = 70, cy = 70, r = 55, a0 = -Math.PI / 2;
    items.forEach(function (it, i) {
      var a1 = a0 + 2 * Math.PI * it.n / total;
      var large = a1 - a0 > Math.PI ? 1 : 0;
      var d = it.n === total ? "M " + cx + " " + (cy - r) + " A " + r + " " + r + " 0 1 1 " + (cx - 0.01) + " " + (cy - r) + " Z" :
        "M " + cx + " " + cy + " L " + (cx + r * Math.cos(a0)) + " " + (cy + r * Math.sin(a0)) + " A " + r + " " + r + " 0 " + large + " 1 " + (cx + r * Math.cos(a1)) + " " + (cy + r * Math.sin(a1)) + " Z";
      s.appendChild(svg("path", { d: d, class: "bar " + it.cls, onclick: function () { if (onPick) { onPick(it.k); } } }, svg("title", { text: it.label + ": " + it.n })));
      s.appendChild(svg("rect", { x: 150, y: 14 + i * 20, width: 10, height: 10, class: it.cls }));
      s.appendChild(svg("text", { x: 166, y: 23 + i * 20, text: it.label + ": " + it.n }));
      a0 = a1;
    });
    s.appendChild(svg("circle", { cx: cx, cy: cy, r: 28, class: "fill-bg" }));
    box.appendChild(s);
    return box;
  }

  // line dibuja la evolución de los totales por severidad de varios reportes.
  function line(title, points) {
    var box = el("div", { class: "chart" }, el("h3", { text: title }));
    if (points.length < 2) { box.appendChild(el("p", { class: "muted small", text: "Hace falta más de un análisis de este equipo." })); return box; }
    var w = 320, h = 140, pad = 24;
    var keys = ["critical", "high", "medium", "low"];
    var max = 1;
    points.forEach(function (p) { keys.forEach(function (k) { max = Math.max(max, p.t[k] || 0); }); });
    var s = svg("svg", { viewBox: "0 0 " + w + " " + h, role: "img", "aria-label": title }, svg("title", { text: title }));
    s.appendChild(svg("line", { x1: pad, y1: h - pad, x2: w - 4, y2: h - pad, class: "axis" }));
    keys.forEach(function (k, ki) {
      var d = points.map(function (p, i) {
        var x = pad + (w - pad - 8) * i / (points.length - 1);
        var y = h - pad - (h - 2 * pad) * (p.t[k] || 0) / max;
        return (i ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1);
      }).join(" ");
      s.appendChild(svg("path", { d: d, class: "line st-line" + (4 - ki) }, svg("title", { text: SA.SEV[4 - ki] })));
    });
    s.appendChild(svg("text", { x: pad, y: h - 6, text: points[0].label }));
    s.appendChild(svg("text", { x: w - 4, y: h - 6, "text-anchor": "end", text: points[points.length - 1].label }));
    s.appendChild(svg("text", { x: 2, y: 12, text: String(max) }));
    box.appendChild(s);
    return box;
  }

  var FIXSTATE = { pending: ["Pendiente", "fill-warn"], applied: ["Aplicada", "fill-ok"], resolved: ["Resuelta", "fill-ok"],
    failed: ["Falló", "fill-danger"], cancelled: ["Cancelada", "fill-muted"], refused: ["Rechazada", "fill-muted"] };

  function render(rows) {
    var S = SA.S, c = SA.clear(SA.$("charts"));
    var sev = [4, 3, 2, 1, 0].map(function (n) { return { k: String(n), n: rows.filter(function (r) { return r.sev === n; }).length, label: SA.SEV[n], cls: "sev" + n }; })
      .filter(function (i) { return i.n > 0; });
    c.appendChild(bars("Hallazgos por severidad", sev, function (k) { SA.setFilter("sev", k); }));
    c.appendChild(bars("Hallazgos por área", count(rows, function (r) { return r.dom; }).map(function (i) { i.label = SA.DOM[i.k] || i.k; return i; }),
      function (k) { SA.setFilter("dom", k); }));
    c.appendChild(bars("Paquetes con más hallazgos", count(rows, function (r) { return r.pkg; }).slice(0, 10), function (k) { SA.setFilter("pkg", k); }));
    c.appendChild(bars("Carpetas con más hallazgos", count(rows, function (r) { return SA.dir(r.path); }).slice(0, 10), function (k) { SA.setFilter("path", k); }));
    c.appendChild(bars("Procesos con más hallazgos", count(rows, function (r) { return r.proc; }).slice(0, 10), function (k) { SA.setFilter("proc", k); }, "Ningún hallazgo con proceso."));
    if (S.view === "fleet" && S.fleet) {
      c.appendChild(bars("Equipos con más hallazgos", count(rows, function (r) { return r.host; }).slice(0, 10), function (k) { SA.setFilter("host", k); }));
      var rounds = (S.fleet.view.rounds || []).map(function (r) { return { label: r.label, t: r.totals_by_severity }; });
      c.appendChild(line("Evolución de la flota", rounds));
      return;
    }
    var fixIDs = {};
    rows.forEach(function (r) { if (r.fix) { fixIDs[r.fix] = true; } });
    var st = {};
    S.fixes.forEach(function (f) { if (fixIDs[f.id]) { st[f.state] = (st[f.state] || 0) + 1; } });
    c.appendChild(donut("Soluciones por estado", Object.keys(st).map(function (k) {
      var d = FIXSTATE[k] || [k, "fill-muted"]; return { k: k, n: st[k], label: d[0], cls: d[1] };
    })));
    var same = S.reports.filter(function (r) { return r.readable && S.report && r.host_id === S.report.host_id; }).slice().reverse();
    c.appendChild(line("Evolución de este equipo", same.map(function (r) { return { label: (r.created_at || r.id).slice(0, 10), t: r.totals }; })));
  }

  return { render: render, bars: bars, count: count };
})();
