// Tabla de hallazgos: orden por cualquier columna, columnas elegibles, páginas de 200 filas,
// resumen, chips de filtros y exportar (FR-011, FR-013, FR-014).
"use strict";
var SATable = (function () {
  var el = SA.el, S = SA.S;
  var COLS = {
    sev: { label: "Severidad", get: function (r) { return r.sev; }, cell: function (r) { return SA.sevPill(r.sev); } },
    title: { label: "Título", get: function (r) { return r.title; } },
    dom: { label: "Área", get: function (r) { return SA.DOM[r.dom] || r.dom; } },
    path: { label: "Ruta", get: function (r) { return r.path || ""; }, cls: "path" },
    pkg: { label: "Paquete", get: function (r) { return r.pkg || ""; } },
    proc: { label: "Proceso", get: function (r) { return r.proc || ""; } },
    state: { label: "Estado", get: function (r) { return SA.STATE[r.state] || r.state; }, cls: "state" },
    fix: { label: "Solución", get: function (r) { return r.fix ? r.fix + (r.mode === "apply" ? " (aplicable)" : " (guía)") : ""; } },
    mconf: { label: "Confianza", get: function (r) { return SA.MCONF[r.mconf] || r.mconf || ""; } },
    kev: { label: "Explotada", get: function (r) { return r.kev ? "sí" : ""; } },
    rule: { label: "Regla", get: function (r) { return r.rule; } },
    host: { label: "Equipo", get: function (r) { return r.host || ""; } },
  };

  function sorted(rows) {
    var col = COLS[S.sort.key] || COLS.sev, d = S.sort.dir;
    return rows.slice().sort(function (a, b) {
      var x = col.get(a), y = col.get(b);
      if (x < y) { return -d; }
      if (x > y) { return d; }
      return b.sev - a.sev;
    });
  }

  function cols() {
    var c = S.cols.slice();
    if (S.view === "fleet" && c.indexOf("host") < 0) { c.unshift("host"); }
    return c;
  }

  function summary(rows) {
    var box = SA.clear(SA.$("summary"));
    var n = [0, 0, 0, 0, 0];
    rows.forEach(function (r) { n[r.sev]++; });
    box.appendChild(el("div", { class: "stat" }, el("div", { class: "n", text: String(rows.length) }), el("div", { class: "l", text: "hallazgos con los filtros" })));
    [4, 3, 2, 1, 0].forEach(function (i) {
      box.appendChild(el("div", { class: "stat" }, el("div", { class: "n", text: String(n[i]) }), el("div", { class: "l", text: SA.SEV[i] })));
    });
    var fp = rows.filter(function (r) { return r.state === "false_positive" || r.state === "accepted"; }).length;
    box.appendChild(el("div", { class: "stat" }, el("div", { class: "n", text: String(fp) }), el("div", { class: "l", text: "marcados por el operador" })));
  }

  function chips() {
    var box = SA.clear(SA.$("chips"));
    Object.keys(S.filters).forEach(function (k) {
      box.appendChild(el("span", { class: "chip" }, SA.FLABEL[k] + ": " + SA.fvalue(k, S.filters[k]),
        el("button", { type: "button", "aria-label": "Quitar filtro " + SA.FLABEL[k], text: "×", onclick: function () { SA.setFilter(k, ""); syncInputs(); } })));
    });
  }

  // syncInputs refleja los filtros en los controles de la barra.
  function syncInputs() {
    var f = S.filters;
    SA.$("f-text").value = f.text || ""; SA.$("f-sev").value = f.sevMin || ""; SA.$("f-dom").value = f.dom || "";
    SA.$("f-path").value = f.path || ""; SA.$("f-pkg").value = f.pkg || ""; SA.$("f-state").value = f.state || "";
    SA.$("f-mconf").value = f.mconf || ""; SA.$("f-mode").value = f.mode || "";
    SA.$("f-kev").checked = !!f.kev; SA.$("f-test").checked = !!f.noTest;
  }

  function table(rows) {
    var t = SA.$("table"), cs = cols();
    var thead = SA.clear(t.tHead), tbody = SA.clear(t.tBodies[0]);
    var tr = el("tr");
    cs.forEach(function (k) {
      var arrow = S.sort.key === k ? (S.sort.dir < 0 ? " ▼" : " ▲") : "";
      tr.appendChild(el("th", { scope: "col", tabindex: "0", text: COLS[k].label + arrow, onclick: function () {
        S.sort = { key: k, dir: S.sort.key === k ? -S.sort.dir : (k === "sev" ? -1 : 1) }; render();
      } }));
    });
    thead.appendChild(tr);
    var list = sorted(rows), start = S.page * S.pageSize, page = list.slice(start, start + S.pageSize);
    page.forEach(function (r) {
      var row = el("tr", { tabindex: "0", onclick: function () { SADetail.open(r); }, onkeydown: function (e) { if (e.key === "Enter") { SADetail.open(r); } } });
      cs.forEach(function (k) {
        var c = COLS[k];
        row.appendChild(el("td", { class: c.cls || "" }, c.cell ? c.cell(r) : String(c.get(r))));
      });
      tbody.appendChild(row);
    });
    if (!page.length) {
      tbody.appendChild(el("tr", {}, el("td", { colspan: String(cs.length), class: "muted", text: "Ningún hallazgo cumple los filtros." })));
    }
    var pages = Math.max(1, Math.ceil(list.length / S.pageSize));
    var pager = SA.clear(SA.$("pager"));
    pager.appendChild(el("button", { type: "button", text: "Anterior", disabled: S.page === 0, onclick: function () { S.page--; render(); } }));
    pager.appendChild(el("span", { text: "Página " + (S.page + 1) + " de " + pages + " (" + list.length + " filas)" }));
    pager.appendChild(el("button", { type: "button", text: "Siguiente", disabled: S.page >= pages - 1, onclick: function () { S.page++; render(); } }));
  }

  function picker() {
    var box = SA.clear(SA.$("col-picker"));
    Object.keys(COLS).forEach(function (k) {
      if (k === "host") { return; }
      box.appendChild(el("label", { class: "check" }, el("input", { type: "checkbox", checked: S.cols.indexOf(k) >= 0, onchange: function (e) {
        if (e.target.checked) { S.cols.push(k); } else { S.cols = S.cols.filter(function (x) { return x !== k; }); }
        render();
      } }), COLS[k].label));
    });
  }

  function render() {
    var rows = SA.filtered();
    chips(); summary(rows); SACharts.render(rows); table(rows);
  }

  function exportRows(kind) {
    var rows = sorted(SA.filtered());
    var stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
    if (kind === "json") {
      SA.download("hallazgos-" + stamp + ".json", "application/json", JSON.stringify(rows, null, 2));
      return;
    }
    var keys = ["host", "sev", "title", "dom", "path", "pkg", "proc", "state", "fix", "mode", "rule", "kev", "mconf", "mverd", "fp"];
    var data = rows.map(function (r) { return keys.map(function (k) { return k === "sev" ? SA.SEV[r.sev] : (r[k] === undefined ? "" : r[k]); }); });
    SA.download("hallazgos-" + stamp + ".csv", "text/csv", SACSV.build(keys, data));
  }

  return { render: render, picker: picker, syncInputs: syncInputs, exportRows: exportRows, COLS: COLS };
})();
