// Detalle de un hallazgo: evidencia, ficha de malware, solución, "Comprobar ahora", marcas y
// acciones locales (US1, US2, US3). Todo dato del reporte se muestra como texto.
"use strict";
var SADetail = (function () {
  var el = SA.el, S = SA.S;
  var VERDICT = { confirmed: "Confirmado", likely_false_positive: "Probable falso positivo", undecided: "Sin decidir" };

  function fmt(v) {
    if (v === null || v === undefined) { return ""; }
    if (typeof v === "object") { return JSON.stringify(v, null, 1); }
    return String(v);
  }

  function kv(obj, skip) {
    var t = el("table", { class: "kv" });
    Object.keys(obj || {}).forEach(function (k) {
      if (skip && skip.indexOf(k) >= 0) { return; }
      t.appendChild(el("tr", {}, el("th", { scope: "row", text: k }), el("td", {}, el("pre", { text: fmt(obj[k]) }))));
    });
    return t;
  }

  function copyBtn(text, label) {
    return el("button", { type: "button", class: "copy", text: label || "Copiar", onclick: function () { SA.copy(text); } });
  }

  function table(head, rows) {
    var t = el("table", {});
    t.appendChild(el("tr", {}, head.map(function (h) { return el("th", { text: h }); })));
    rows.forEach(function (r) { t.appendChild(el("tr", {}, r.map(function (c) { return el("td", { text: fmt(c) }); }))); });
    return t;
  }

  var body = function () { return SA.$("drawer-body"); };

  function open(row) {
    S.current = { row: row };
    SA.$("drawer").classList.remove("hidden");
    var b = SA.clear(body());
    b.appendChild(el("p", { class: "muted", text: "Cargando…" }));
    var foreign = S.view === "fleet" && row.report;
    var url = foreign ? "/api/fleet/finding?report=" + encodeURIComponent(row.report) + "&fp=" + encodeURIComponent(row.fp)
      : "/api/finding?id=" + encodeURIComponent(S.report.id) + "&fp=" + encodeURIComponent(row.fp);
    SA.api(url).then(function (j) {
      S.current.finding = j.finding; S.current.fix = j.fix;
      S.current.local = !foreign && S.report && S.report.same_host;
      render();
    }).catch(function (e) { SA.clear(body()).appendChild(el("p", { class: "msg", text: e.message })); });
  }

  function firstCommand(f) {
    var steps = (f.remediation && f.remediation.steps) || [];
    for (var i = 0; i < steps.length; i++) { if (steps[i].command) { return steps[i].command; } }
    return (S.current.fix && S.current.fix.fix_command) || "";
  }

  function render() {
    var c = S.current, f = c.finding, b = SA.clear(body()), ev = f.evidence || {};
    var row = c.row;
    b.appendChild(el("h2", { text: f.title }));
    b.appendChild(el("p", {}, SA.sevPill(SA.SEV.indexOf(cap(f.severity)) >= 0 ? SA.SEV.indexOf(cap(f.severity)) : row.sev), " ",
      el("span", { class: "muted", text: (SA.DOM[f.domain] || f.domain) + " · " + f.rule_id }),
      row.state && row.state !== "open" ? el("strong", { text: " · " + (SA.STATE[row.state] || row.state) }) : null));
    if (ev.operator_mark) {
      var om = ev.operator_mark;
      b.appendChild(el("div", { class: "box ok" }, el("strong", { text: (om.kind === "false_positive" ? "Falso positivo" : "Aceptado") + " (marcado por el operador)" }),
        el("p", { text: "Motivo: " + om.reason }), el("p", { class: "muted small", text: "Por " + om.by + " el " + om.at + (ev.original_severity ? " · severidad original: " + ev.original_severity : "") })));
    }
    if (ev.operator_mark_expired) {
      b.appendChild(el("div", { class: "box warn", text: "El archivo cambió desde que se marcó (" + ev.operator_mark_expired.reason + "): la marca ya no vale." }));
    }
    if (!c.local) {
      b.appendChild(el("div", { class: "box warn", text: "Reporte de otro equipo: las acciones locales no están disponibles; puede copiar el comando para ejecutarlo en ese equipo." }));
    }
    b.appendChild(actions(f));
    b.appendChild(el("div", { id: "live" }));
    if (f.risk) { b.appendChild(el("h3", { text: "Riesgo" })); b.appendChild(el("p", { text: f.risk })); }
    if (f.malware_intel) { b.appendChild(malware(f.malware_intel)); }
    b.appendChild(el("h3", { text: "Evidencia" }));
    b.appendChild(kv(ev, ["operator_mark", "operator_mark_expired"]));
    if (f.remediation && f.remediation.steps && f.remediation.steps.length) {
      b.appendChild(el("h3", { text: "Pasos de la solución" }));
      f.remediation.steps.forEach(function (s) {
        b.appendChild(el("div", { class: "step" }, el("div", { text: s.order + ". " + s.description + (s.requires_admin ? " (requiere administrador)" : "") }),
          s.command ? el("pre", { text: s.command }) : null, s.command ? copyBtn(s.command) : null,
          s.notes ? el("p", { class: "muted small", text: s.notes }) : null));
      });
    }
    if (f.verification) {
      b.appendChild(el("h3", { text: "Verificación" }));
      b.appendChild(el("p", { text: f.verification.description }));
      if (f.verification.command) { b.appendChild(el("pre", { text: f.verification.command })); b.appendChild(copyBtn(f.verification.command)); }
    }
    if (c.fix) {
      b.appendChild(el("h3", { text: "Solución del plan: " + c.fix.id }));
      b.appendChild(el("p", { text: c.fix.title + (c.fix.applyable ? " · aplicable desde la herramienta" : " · solo guía" + (c.fix.guide_only_reason ? " (" + c.fix.guide_only_reason + ")" : "")) }));
    }
    if (f.references && f.references.length) {
      b.appendChild(el("h3", { text: "Referencias" }));
      b.appendChild(el("ul", {}, f.references.map(function (r) { return el("li", { text: (r.type || "") + " " + (r.id || "") + " " + (r.url || "") }); })));
    }
  }

  function cap(s) { return { info: "Info", low: "Baja", medium: "Media", high: "Alta", critical: "Crítica" }[s] || s; }

  function malware(mi) {
    var box = el("div", { class: "box" }, el("h3", { text: "Ficha del malware" }));
    box.appendChild(kv({ familia: mi.family ? mi.family.name : "no identificada", tipo: mi.type_label || mi.type, confianza: SA.MCONF[mi.confidence] || mi.confidence,
      veredicto: mi.verdict, motivo: mi.verdict_reason, dueño: mi.owner ? (mi.owner.name + " " + (mi.owner.version || "") + " (" + mi.owner.kind + ")") : "ninguno",
      descripción: mi.description }));
    if (mi.matches && mi.matches.length) {
      box.appendChild(el("h3", { text: "Por qué se marcó" }));
      box.appendChild(table(["Motor", "Regla", "Confianza", "Fuente"], mi.matches.map(function (m) { return [m.engine, m.rule, m.confidence, m.source]; })));
    }
    var l = mi.links || {};
    if (l.processes && l.processes.length) { box.appendChild(el("h3", { text: "Procesos (al analizar)" })); box.appendChild(table(["PID", "Usuario", "Ejecutable", "Línea de comando"], l.processes.map(function (p) { return [p.pid, p.user, p.exe, p.cmdline]; }))); }
    if (l.network && l.network.length) { box.appendChild(el("h3", { text: "Red (al analizar)" })); box.appendChild(table(["PID", "Proto", "Local", "Remoto", "Estado"], l.network.map(function (n) { return [n.pid, n.proto, n.local, n.remote, n.state]; }))); }
    if (l.persistence && l.persistence.length) { box.appendChild(el("h3", { text: "Persistencia (al analizar)" })); box.appendChild(table(["Mecanismo", "Ubicación", "Línea"], l.persistence.map(function (p) { return [p.mechanism, p.location, p.line]; }))); }
    return box;
  }

  function actions(f) {
    var c = S.current, row = c.row, local = c.local, path = row.path, cmd = firstCommand(f);
    var tip = local ? null : "Reporte de otro equipo: solo copiar";
    var a = el("div", { class: "actions" });
    a.appendChild(el("button", { type: "button", class: "primary", text: "Comprobar ahora", disabled: !local || !path, title: tip, onclick: inspect }));
    a.appendChild(el("button", { type: "button", text: "Marcar falso positivo", disabled: !local, title: tip, onclick: function () { mark("false_positive"); } }));
    a.appendChild(el("button", { type: "button", text: "Aceptar el riesgo", disabled: !local, title: tip, onclick: function () { mark("accepted"); } }));
    if (row.state && row.state !== "open") {
      a.appendChild(el("button", { type: "button", text: "Deshacer marca", disabled: !local, onclick: unmark }));
    }
    a.appendChild(el("button", { type: "button", text: "Abrir carpeta", disabled: !local || !path, title: tip, onclick: function () { act("/api/open-folder"); } }));
    a.appendChild(el("button", { type: "button", text: "Abrir terminal aquí", disabled: !local || !path, title: tip, onclick: function () { act("/api/open-terminal"); } }));
    if (cmd) { a.appendChild(copyBtn(cmd, "Copiar comando")); }
    if (path) { a.appendChild(copyBtn(path, "Copiar ruta")); }
    if (c.fix) {
      a.appendChild(el("button", { type: "button", text: "Resolver paso a paso", disabled: !local, title: tip, onclick: function () { act("/api/start-steps", true); } }));
    }
    if (S.session && S.session.ai && !(S.view === "fleet" && row.report)) {
      a.appendChild(el("button", { type: "button", text: "Preguntar a la IA", onclick: function () { SAChat.openFor("finding"); } }));
    }
    return a;
  }

  function act(url, steps) {
    var c = S.current, body = { id: S.report.id };
    if (steps) { body.fix_id = c.fix.id; } else { body.fp = c.row.fp; body.path = c.row.path; }
    SA.api(url, { method: "POST", body: body }).then(function (j) {
      SA.notice(j.message + (j.opened ? "" : (j.command ? " Comando: " + j.command : "")), j.opened ? "" : "danger");
    }).catch(function (e) {
      var extra = e.body && e.body.command ? " Comando para copiar: " + e.body.command : "";
      SA.notice(e.message + extra, "danger");
    });
  }

  function inspect() {
    var live = SA.clear(SA.$("live"));
    live.appendChild(el("p", { class: "muted", text: "Comprobando en vivo… (hasta 10 s)" }));
    SA.api("/api/inspect", { method: "POST", body: { id: S.report.id, fp: S.current.row.fp } }).then(function (r) {
      S.current.inspect = r;
      renderLive(r);
    }).catch(function (e) { SA.clear(live).appendChild(el("p", { class: "msg", text: e.message })); });
  }

  function renderLive(r) {
    var live = SA.clear(SA.$("live"));
    var box = el("div", { class: "box " + (r.suggestion.verdict === "confirmed" ? "danger" : r.suggestion.verdict === "likely_false_positive" ? "ok" : "warn") });
    box.appendChild(el("div", { class: "verdict " + r.suggestion.verdict, text: "Sugerencia: " + VERDICT[r.suggestion.verdict] }));
    box.appendChild(el("p", { class: "muted small", text: "Calculada con reglas fijas a partir de las señales; la decisión es del operador. Comprobado: " + r.at }));
    live.appendChild(box);
    var pos = r.signals.filter(function (s) { return s.direction === "+"; }), neg = r.signals.filter(function (s) { return s.direction === "-"; });
    live.appendChild(el("div", { class: "signals" },
      el("div", {}, el("h3", { text: "A favor de que sea malware" }), el("ul", {}, pos.length ? pos.map(sig) : el("li", { class: "muted", text: "ninguna" }))),
      el("div", {}, el("h3", { text: "En contra" }), el("ul", {}, neg.length ? neg.map(sig) : el("li", { class: "muted", text: "ninguna" })))));
    if (r.diff.length) { live.appendChild(el("h3", { text: "Cambios desde el análisis" })); live.appendChild(el("ul", { class: "diff" }, r.diff.map(function (d) { return el("li", { text: d.text }); }))); }
    if (r.incomplete.length) {
      live.appendChild(el("div", { class: "box warn" }, el("strong", { text: "No se pudo ver" }), el("ul", {}, r.incomplete.map(function (g) { return el("li", { text: g.reason }); }))));
    }
    if (r.file) {
      live.appendChild(el("h3", { text: "Archivo ahora" }));
      live.appendChild(kv(r.file.exists ? { ruta: r.file.path, tamaño: r.file.size, permisos: r.file.mode, modificado: r.file.mtime, sha256: r.file.sha256, "sha256 en el reporte": r.file.sha256_report, cambió: r.file.changed ? "sí" : "no" } : { ruta: r.file.path, estado: "ya no existe" }));
    }
    live.appendChild(kv({ dueño: r.owner ? (r.owner.name + " " + (r.owner.version || "") + " (" + r.owner.kind + ") integridad: " + (r.owner.integrity || "desconocida")) : "ninguno conocido",
      firma: r.signature.status + (r.signature.signer ? " · " + r.signature.signer : "") + (r.signature.detail ? " · " + r.signature.detail : "") }));
    live.appendChild(el("h3", { text: "Procesos reales" }));
    if (!r.processes.length) { live.appendChild(el("p", { class: "muted", text: "Ningún proceso lo ejecuta ahora." })); }
    r.processes.forEach(function (p) {
      var chain = p.parents.slice().reverse().map(function (x) { return x.name + " (" + x.pid + ")"; }).concat([p.name + " (" + p.pid + ")"]).join(" → ");
      live.appendChild(el("div", { class: "box" }, el("strong", { text: "PID " + p.pid + " · " + (p.user || "?") + " · desde " + (p.started_at || "?") }),
        el("div", { class: "small", text: "CPU " + p.cpu_pct.toFixed(1) + "% · memoria " + Math.round(p.rss_bytes / 1048576) + " MiB · vínculo: " + p.via + (p.deleted ? " · binario borrado" : "") }),
        el("div", { class: "small", text: chain }), el("pre", { text: p.cmdline || p.exe })));
    });
    if (r.network.length) {
      live.appendChild(el("h3", { text: "Conexiones" }));
      live.appendChild(table(["PID", "Proto", "Local", "Remoto", "Estado", "Pública", "Expuesto"], r.network.map(function (n) { return [n.pid, n.proto, n.local, n.remote, n.state, n.public_remote ? "sí" : "", n.exposed ? "sí" : ""]; })));
    }
    if (r.persistence.length) {
      live.appendChild(el("h3", { text: "Persistencia" }));
      live.appendChild(table(["Mecanismo", "Ubicación", "Línea"], r.persistence.map(function (p) { return [p.mechanism, p.location, p.line]; })));
    }
  }

  function sig(s) { return el("li", { text: s.text + (s.decisive ? " (decisiva)" : " (" + s.direction + s.weight + ")") + (s.source === "live" ? " · en vivo" : "") }); }

  var markKind = null;
  function mark(kind) {
    markKind = kind;
    SA.$("mark-title").textContent = kind === "false_positive" ? "Marcar como falso positivo" : "Aceptar el riesgo";
    SA.$("mark-reason").value = ""; SA.$("mark-msg").textContent = "";
    SA.$("mark-dialog").showModal();
  }
  function saveMark(ev) {
    ev.preventDefault();
    var reason = SA.$("mark-reason").value.trim();
    if (reason.length < 3 || reason.length > 500) { SA.$("mark-msg").textContent = "El motivo debe tener entre 3 y 500 caracteres."; return; }
    SA.api("/api/mark", { method: "POST", body: { id: S.report.id, fp: S.current.row.fp, kind: markKind, reason: reason } }).then(function () {
      SA.$("mark-dialog").close();
      setState(markKind);
      SA.notice("Marca guardada. En el próximo análisis el hallazgo saldrá como Info y fuera del plan.");
    }).catch(function (e) { SA.$("mark-msg").textContent = e.message; });
  }
  function unmark() {
    SA.api("/api/unmark", { method: "POST", body: { id: S.report.id, fp: S.current.row.fp } }).then(function () {
      setState("open"); SA.notice("Marca quitada.");
    }).catch(function (e) { SA.notice(e.message, "danger"); });
  }
  function setState(st) {
    var fp = S.current.row.fp;
    S.current.row.state = st;
    SAMain.reload().then(function () {
      var row = S.rows.filter(function (r) { return r.fp === fp; })[0] || S.current.row;
      open(row);
    });
  }

  function init() {
    SA.$("drawer-close").addEventListener("click", function () { SA.$("drawer").classList.add("hidden"); });
    SA.$("mark-form").addEventListener("submit", saveMark);
    SA.$("mark-cancel").addEventListener("click", function () { SA.$("mark-dialog").close(); });
  }

  return { open: open, init: init };
})();
