// Arranque de la consola: sesión, lista de reportes, filtros, comparar y latido.
"use strict";
var SAMain = (function () {
  var el = SA.el, S = SA.S;

  function loadReport(id) {
    SA.notice("Cargando el reporte…");
    return SA.api("/api/report?id=" + encodeURIComponent(id)).then(function (j) {
      S.report = j.report; S.fixes = j.fixes || [];
      return SA.api("/api/report/index?id=" + encodeURIComponent(id));
    }).then(function (rows) {
      S.rows = rows || []; S.view = "report";
      SA.$("table-title").textContent = "Hallazgos de " + (S.report.hostname || S.report.id);
      fillDomains();
      SA.notice(S.report.same_host ? "" : "Este reporte es de otro equipo (" + S.report.hostname + "): las acciones locales no están disponibles.");
      SATable.render();
    }).catch(function (e) { SA.notice(e.message, "danger"); });
  }

  function fillDomains() {
    var sel = SA.$("f-dom"), seen = {};
    SA.clear(sel).appendChild(el("option", { value: "", text: "Todas las áreas" }));
    S.rows.forEach(function (r) { seen[r.dom] = true; });
    Object.keys(seen).sort().forEach(function (d) { sel.appendChild(el("option", { value: d, text: SA.DOM[d] || d })); });
    sel.value = S.filters.dom || "";
  }

  function backToReport() {
    S.view = "report";
    ["view-compare", "view-fleet"].forEach(function (v) { SA.$(v).classList.add("hidden"); });
    if (!S.report) { SA.$("empty").classList.remove("hidden"); return; }
    SA.$("view-report").classList.remove("hidden");
    SA.$("table-title").textContent = "Hallazgos de " + (S.report.hostname || S.report.id);
    if (S.filters.host) { SA.setFilter("host", ""); }
    SATable.render();
  }

  // ---- comparar ----
  function compare() {
    if (!S.report) { return; }
    var prev = S.reports.filter(function (r) { return r.readable && r.host_id === S.report.host_id && r.id !== S.report.id; });
    var sel = SA.clear(SA.$("cmp-prev"));
    if (!prev.length) { SA.notice("No hay otro análisis de este equipo para comparar.", "danger"); return; }
    prev.forEach(function (r) { sel.appendChild(el("option", { value: r.id, text: r.id })); });
    SA.$("view-report").classList.add("hidden"); SA.$("view-compare").classList.remove("hidden");
    runCompare();
  }
  function runCompare() {
    var prevID = SA.$("cmp-prev").value, body = SA.clear(SA.$("cmp-body")), tabs = SA.clear(SA.$("cmp-tabs"));
    SA.api("/api/diff?prev=" + encodeURIComponent(prevID) + "&curr=" + encodeURIComponent(S.report.id)).then(function (d) {
      var byFP = {};
      S.rows.forEach(function (r) { byFP[r.fp] = r; });
      var sets = {
        nuevos: (d["new"] || []).map(function (fp) { return byFP[fp]; }).filter(Boolean),
        resueltos: d.resolved || [],
        persistentes: (d.persistent || []).map(function (fp) { return byFP[fp]; }).filter(Boolean),
      };
      function show(name) {
        SA.clear(body);
        Array.prototype.forEach.call(tabs.children, function (b) { b.classList.toggle("active", b.dataset.k === name); });
        var t = el("table", {}, el("tr", {}, ["Severidad", "Título", "Área"].map(function (h) { return el("th", { text: h }); })));
        sets[name].forEach(function (r) {
          t.appendChild(el("tr", { onclick: name === "resueltos" ? null : function () { SADetail.open(r); } },
            el("td", {}, SA.sevPill(r.sev)), el("td", { text: r.title }), el("td", { text: SA.DOM[r.dom] || r.dom })));
        });
        body.appendChild(el("div", { class: "table-wrap" }, t));
      }
      Object.keys(sets).forEach(function (k) {
        tabs.appendChild(el("button", { type: "button", "data-k": k, text: k[0].toUpperCase() + k.slice(1) + " (" + sets[k].length + ")", onclick: function () { show(k); } }));
      });
      show("nuevos");
    }).catch(function (e) { body.appendChild(el("p", { class: "msg", text: e.message })); });
  }

  function bindFilters() {
    function txt(id, key) {
      var t = null;
      SA.$(id).addEventListener("input", function (e) { clearTimeout(t); t = setTimeout(function () { SA.setFilter(key, e.target.value.trim()); }, 200); });
    }
    txt("f-text", "text"); txt("f-path", "path"); txt("f-pkg", "pkg");
    [["f-sev", "sevMin"], ["f-dom", "dom"], ["f-state", "state"], ["f-mconf", "mconf"], ["f-mode", "mode"]].forEach(function (p) {
      SA.$(p[0]).addEventListener("change", function (e) { SA.setFilter(p[1], e.target.value); });
    });
    SA.$("f-kev").addEventListener("change", function (e) { SA.setFilter("kev", e.target.checked); });
    SA.$("f-test").addEventListener("change", function (e) { SA.setFilter("noTest", e.target.checked); });
    SA.$("f-clear").addEventListener("click", function () { S.filters = {}; SATable.syncInputs(); SA.changed(); });
    SA.$("exp-csv").addEventListener("click", function () { SATable.exportRows("csv"); });
    SA.$("exp-json").addEventListener("click", function () { SATable.exportRows("json"); });
    SA.$("btn-compare").addEventListener("click", compare);
    SA.$("cmp-prev").addEventListener("change", runCompare);
    SA.$("cmp-close").addEventListener("click", backToReport);
    SA.$("report-select").addEventListener("change", function (e) { loadReport(e.target.value); });
    document.querySelectorAll("[data-copy-from]").forEach(function (b) {
      b.addEventListener("click", function () { SA.copy(SA.$(b.getAttribute("data-copy-from")).textContent); });
    });
    SA.onChange(SATable.render);
  }

  function start() {
    SA.api("/api/session").then(function (s) {
      S.session = s;
      SA.$("hostname").textContent = s.hostname;
      var p = SA.$("badge-priv");
      p.textContent = s.elevated ? "Lectura con privilegios" : "Sin privilegios: cobertura reducida";
      p.className = "badge " + (s.elevated ? "ok" : "warn");
      SA.loadFilters(); SATable.syncInputs(); SATable.picker(); bindFilters();
      SADetail.init(); SAChat.init(); SAFleet.init();
      setInterval(function () { SA.api("/api/heartbeat", { method: "POST", body: {} }).catch(function () { /* la consola se cerró */ }); }, 60000);
      return SA.api("/api/reports");
    }).then(function (l) {
      S.reports = (l && l.reports) || [];
      var sel = SA.clear(SA.$("report-select"));
      var readable = S.reports.filter(function (r) { return r.readable; });
      S.reports.forEach(function (r) {
        sel.appendChild(el("option", { value: r.id, disabled: !r.readable, text: r.id + (r.readable ? "" : " (" + r.reason + ")") + (r.same_host || !r.readable ? "" : " · otro equipo") }));
      });
      if (!readable.length) {
        SA.$("view-report").classList.add("hidden"); SA.$("empty").classList.remove("hidden");
        if (S.reports.length) { SA.notice("Hay reportes, pero no se pueden leer: " + S.reports[0].reason, "danger"); }
        return;
      }
      var first = readable.filter(function (r) { return r.same_host; })[0] || readable[0];
      sel.value = first.id;
      return loadReport(first.id);
    }).catch(function (e) { SA.notice(e.message, "danger"); });
  }

  // reload vuelve a pedir el índice (después de marcar o desmarcar: severidad y estado actuales).
  function reload() { return S.report ? loadReport(S.report.id) : Promise.resolve(); }

  return { start: start, backToReport: backToReport, reload: reload };
})();
SAMain.start();
