// Vista de flota (US5): el operador elige reportes; la consola los valida y los agrega con el
// mismo cálculo que `fleet`. Son solo datos: los hallazgos se abren sin acciones locales.
"use strict";
var SAFleet = (function () {
  var el = SA.el, S = SA.S;

  function load(files) {
    if (!files || !files.length) { return; }
    var fd = new FormData(), n = 0;
    for (var i = 0; i < files.length; i++) {
      var f = files[i];
      if (/\.json$/i.test(f.name) && (!f.webkitRelativePath || /report\.json$/i.test(f.name))) { fd.append("reports", f, f.webkitRelativePath || f.name); n++; }
    }
    if (!n) { SA.notice("No se eligió ningún report.json.", "danger"); return; }
    if (n > 200) { SA.notice("Como máximo 200 reportes.", "danger"); return; }
    SA.notice("Cargando " + n + " reportes…");
    SA.api("/api/fleet/load", { method: "POST", body: fd }).then(function (j) {
      S.fleet = j; S.view = "fleet"; SA.notice("");
      show();
    }).catch(function (e) { SA.notice(e.message, "danger"); });
  }

  function show() {
    var b = SA.clear(SA.$("fleet-body"));
    if (!S.fleet) { b.appendChild(el("p", { class: "muted", text: "Cargue los report.json recogidos de cada servidor." })); return; }
    var v = S.fleet.view;
    b.appendChild(el("p", { text: v.inputs.processed + " reportes válidos" + (v.inputs.rejected.length ? ", " + v.inputs.rejected.length + " rechazados" : "") + "." }));
    if (v.inputs.rejected.length) {
      b.appendChild(el("ul", {}, v.inputs.rejected.map(function (r) { return el("li", { class: "msg", text: r.file + ": " + r.reason }); })));
    }
    var t = el("table", {}, el("tr", {}, ["Equipo", "Sistema", "Riesgo", "Crítica", "Alta", "Media", "Baja", "Último análisis", "Fin de soporte"].map(function (h) { return el("th", { text: h }); })));
    (v.hosts || []).forEach(function (h) {
      var o = h.open_by_severity || {};
      t.appendChild(el("tr", { tabindex: "0", onclick: function () { SA.setFilter("host", h.hostname); backToTable(); } },
        el("td", { text: h.hostname }), el("td", { text: h.os || "" }), el("td", { text: String(h.risk_score) }), el("td", { text: String(o.critical || 0) }),
        el("td", { text: String(o.high || 0) }), el("td", { text: String(o.medium || 0) }), el("td", { text: String(o.low || 0) }),
        el("td", { text: h.last_scan_at || "" }), el("td", { text: h.eol ? "sí" : "" })));
    });
    b.appendChild(el("div", { class: "table-wrap" }, t));
    b.appendChild(el("p", {}, el("button", { type: "button", class: "primary", text: "Ver los hallazgos de la flota con filtros y gráficas", onclick: backToTable })));
  }

  function backToTable() {
    S.view = "fleet";
    SA.$("view-fleet").classList.add("hidden");
    SA.$("view-report").classList.remove("hidden");
    SA.$("table-title").textContent = "Hallazgos de la flota (" + S.fleet.rows.length + ")";
    SATable.render();
  }

  function init() {
    SA.$("btn-fleet").addEventListener("click", function () {
      SA.$("view-report").classList.add("hidden"); SA.$("view-compare").classList.add("hidden");
      SA.$("view-fleet").classList.remove("hidden"); SA.$("empty").classList.add("hidden");
      show();
    });
    SA.$("fleet-close").addEventListener("click", function () { SAMain.backToReport(); });
    SA.$("fleet-files").addEventListener("change", function (e) { load(e.target.files); });
    SA.$("fleet-dir").addEventListener("change", function (e) { load(e.target.files); });
  }

  return { init: init };
})();
