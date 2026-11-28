// Núcleo de la consola: estado, utilidades de DOM (solo texto, nunca HTML), llamadas a la API
// y filtros. Los datos del sistema analizado se insertan siempre con textContent.
"use strict";
var SA = (function () {
  var S = {
    session: null, reports: [], report: null, rows: [], fixes: [], view: "report",
    filters: {}, sort: { key: "sev", dir: -1 }, page: 0, pageSize: 200,
    cols: ["sev", "title", "dom", "path", "pkg", "state", "fix"],
    fleet: null, current: null,
  };

  var SEV = ["Info", "Baja", "Media", "Alta", "Crítica"];
  var DOM = {
    os_packages: "Paquetes del sistema", app_dependencies: "Dependencias de aplicaciones", network_ports: "Puertos",
    processes: "Procesos", malware: "Malware", persistence: "Persistencia", accounts: "Cuentas", hardening: "Configuración",
    filesystem: "Archivos y secretos", patch_level: "Parches", registry: "Registro",
  };
  var STATE = { open: "Abierto", false_positive: "Falso positivo", accepted: "Aceptado", expired: "Marca vencida" };
  var MCONF = { exact: "Coincidencia exacta", rule: "Regla", heuristic: "Heurística" };

  // el crea un elemento. attrs: clases, atributos y eventos (on*). Los hijos de tipo texto se
  // agregan como nodos de texto: nunca se interpreta HTML.
  function el(tag, attrs) {
    var e = document.createElement(tag);
    if (attrs) {
      for (var k in attrs) {
        if (!Object.prototype.hasOwnProperty.call(attrs, k) || attrs[k] === undefined || attrs[k] === null) { continue; }
        if (k === "class") { e.className = attrs[k]; }
        else if (k === "text") { e.textContent = attrs[k]; }
        else if (k.slice(0, 2) === "on") { e.addEventListener(k.slice(2), attrs[k]); }
        else if (k === "disabled" || k === "checked" || k === "selected") { e[k] = !!attrs[k]; }
        else { e.setAttribute(k, attrs[k]); }
      }
    }
    for (var i = 2; i < arguments.length; i++) { add(e, arguments[i]); }
    return e;
  }
  function add(e, c) {
    if (c === null || c === undefined || c === false) { return; }
    if (Array.isArray(c)) { c.forEach(function (x) { add(e, x); }); return; }
    if (typeof c === "string" || typeof c === "number") { e.appendChild(document.createTextNode(String(c))); return; }
    e.appendChild(c);
  }
  function clear(e) { while (e.firstChild) { e.removeChild(e.firstChild); } return e; }
  function $(id) { return document.getElementById(id); }
  function svg(tag, attrs) {
    var e = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (var k in attrs || {}) {
      if (k === "text") { e.textContent = attrs[k]; }
      else if (k.slice(0, 2) === "on") { e.addEventListener(k.slice(2), attrs[k]); }
      else { e.setAttribute(k, attrs[k]); }
    }
    for (var i = 2; i < arguments.length; i++) { if (arguments[i]) { e.appendChild(arguments[i]); } }
    return e;
  }

  function notice(text, kind) {
    var n = $("notice");
    n.className = "banner" + (kind ? " " + kind : "");
    n.textContent = text;
    if (!text) { n.classList.add("hidden"); }
  }

  // api llama a la consola. Los POST llevan el token CSRF de la sesión.
  function api(path, opts) {
    opts = opts || {};
    var h = {};
    if (opts.body !== undefined && !(opts.body instanceof FormData)) { h["Content-Type"] = "application/json"; }
    if (opts.method && opts.method !== "GET") { h["X-SA-CSRF"] = S.session ? S.session.csrf : ""; }
    return fetch(path, {
      method: opts.method || "GET", headers: h, credentials: "same-origin",
      body: opts.body === undefined ? undefined : (opts.body instanceof FormData ? opts.body : JSON.stringify(opts.body)),
    }).then(function (r) {
      if (r.status === 401) { location.replace("/"); throw new Error("Sesión vencida."); }
      if (opts.raw) { return r; }
      return r.text().then(function (t) {
        var j = null;
        try { j = t ? JSON.parse(t) : null; } catch (e) { j = { message: t }; }
        if (!r.ok) { var err = new Error((j && j.message) || ("Error " + r.status)); err.status = r.status; err.body = j; throw err; }
        return j;
      });
    });
  }

  function copy(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).then(function () { notice("Copiado al portapapeles."); setTimeout(function () { notice(""); }, 1500); });
    }
    var t = el("textarea", {}); t.value = text; document.body.appendChild(t); t.select();
    try { document.execCommand("copy"); notice("Copiado al portapapeles."); } catch (e) { notice("No se pudo copiar."); }
    document.body.removeChild(t);
    return Promise.resolve();
  }

  function download(name, type, data) {
    var url = URL.createObjectURL(new Blob([data], { type: type }));
    var a = el("a", { href: url, download: name });
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
  }

  // ---- filtros ----
  var FKEY = "sa.console.filters.";
  function saveFilters() {
    try { if (S.session) { localStorage.setItem(FKEY + S.session.host_id, JSON.stringify(S.filters)); } } catch (e) { /* sin almacenamiento */ }
  }
  function loadFilters() {
    try { var v = localStorage.getItem(FKEY + S.session.host_id); if (v) { S.filters = JSON.parse(v) || {}; } } catch (e) { S.filters = {}; }
  }

  function dir(p) { if (!p) { return ""; } var i = p.lastIndexOf("/"); if (i <= 0) { i = p.lastIndexOf("\\"); } return i > 0 ? p.slice(0, i) : p; }

  function match(r) {
    var f = S.filters;
    if (f.text) {
      var q = f.text.toLowerCase();
      if ((r.title + " " + (r.path || "") + " " + (r.pkg || "") + " " + r.rule + " " + (r.proc || "")).toLowerCase().indexOf(q) < 0) { return false; }
    }
    if (f.sevMin !== undefined && f.sevMin !== "" && r.sev < +f.sevMin) { return false; }
    if (f.sev !== undefined && f.sev !== "" && r.sev !== +f.sev) { return false; }
    if (f.dom && r.dom !== f.dom) { return false; }
    if (f.path && (r.path || "").toLowerCase().indexOf(f.path.toLowerCase()) < 0) { return false; }
    if (f.pkg && (r.pkg || "").toLowerCase().indexOf(f.pkg.toLowerCase()) < 0) { return false; }
    if (f.proc && r.proc !== f.proc) { return false; }
    if (f.state && r.state !== f.state) { return false; }
    if (f.mconf && r.mconf !== f.mconf) { return false; }
    if (f.mverd && r.mverd !== f.mverd) { return false; }
    if (f.mode === "none" && r.fix) { return false; }
    if (f.mode && f.mode !== "none" && r.mode !== f.mode) { return false; }
    if (f.kev && !r.kev) { return false; }
    if (f.noTest && r.test) { return false; }
    if (f.host && r.host !== f.host) { return false; }
    if (f.fix && r.fix !== f.fix) { return false; }
    return true;
  }

  var FLABEL = {
    text: "Texto", sevMin: "Severidad mínima", sev: "Severidad", dom: "Área", path: "Ruta", pkg: "Paquete", proc: "Proceso",
    state: "Estado", mconf: "Confianza", mverd: "Veredicto", mode: "Solución", kev: "Explotación conocida",
    noTest: "Sin archivos de prueba", host: "Equipo", fix: "Solución",
  };
  function fvalue(k, v) {
    if (k === "sevMin" || k === "sev") { return SEV[+v]; }
    if (k === "dom") { return DOM[v] || v; }
    if (k === "state") { return STATE[v] || v; }
    if (k === "mconf") { return MCONF[v] || v; }
    if (k === "mode") { return { apply: "Aplicable", guide: "Solo guía", none: "Sin solución" }[v] || v; }
    if (v === true) { return "sí"; }
    return String(v);
  }

  var listeners = [];
  function onChange(fn) { listeners.push(fn); }
  function changed() { S.page = 0; saveFilters(); listeners.forEach(function (fn) { fn(); }); }
  function setFilter(k, v) {
    if (v === "" || v === false || v === undefined || v === null) { delete S.filters[k]; } else { S.filters[k] = v; }
    changed();
  }

  function filtered() { var src = S.view === "fleet" && S.fleet ? S.fleet.rows : S.rows; return src.filter(match); }

  function sevPill(n) { return el("span", { class: "sevpill sev" + n, text: SEV[n] || "?" }); }

  return {
    S: S, SEV: SEV, DOM: DOM, STATE: STATE, MCONF: MCONF, el: el, svg: svg, add: add, clear: clear, $: $, api: api,
    notice: notice, copy: copy, download: download, match: match, filtered: filtered, setFilter: setFilter,
    onChange: onChange, changed: changed, loadFilters: loadFilters, saveFilters: saveFilters, FLABEL: FLABEL,
    fvalue: fvalue, sevPill: sevPill, dir: dir,
  };
})();
