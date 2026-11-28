// Exportar a CSV con protección contra inyección de fórmulas (spec 008 FR-014; research R5).
"use strict";
var SACSV = (function () {
  function cell(v) {
    var s = v === null || v === undefined ? "" : String(v);
    // Una celda que empieza por = + - @ o tabulador se interpretaría como fórmula en una hoja
    // de cálculo: se le antepone una comilla simple.
    if (/^[=+\-@\t\r]/.test(s)) { s = "'" + s; }
    if (/[",\n\r]/.test(s)) { s = '"' + s.replace(/"/g, '""') + '"'; }
    return s;
  }
  function build(header, rows) {
    var out = [header.map(cell).join(",")];
    for (var i = 0; i < rows.length; i++) { out.push(rows[i].map(cell).join(",")); }
    return out.join("\r\n") + "\r\n";
  }
  return { cell: cell, build: build };
})();
if (typeof module !== "undefined") { module.exports = SACSV; }
