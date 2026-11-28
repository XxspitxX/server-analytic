// Chat con la IA opcional (US4). La página solo manda la pregunta y el historial: la evidencia
// la arma la consola desde el reporte. Los comandos de la respuesta se muestran como "sugerido
// por la IA, no verificado" y solo se pueden copiar (nunca se ejecutan ni marcan nada).
"use strict";
var SAChat = (function () {
  var el = SA.el, S = SA.S;
  var history = [];

  function status() {
    SA.api("/api/ai/status").then(function (st) {
      if (!st) { return; }
      var b = SA.$("badge-ai");
      b.classList.remove("hidden");
      b.className = "badge " + (st.reachable ? "ok" : "danger");
      b.textContent = "IA: " + st.name + " · " + (st.model || "?") + (st.reachable ? "" : " · sin respuesta");
      SA.$("chat-status").textContent = st.error ? st.error : (st.model || "");
    }).catch(function () { /* el estado es informativo */ });
  }

  function openFor(scope) {
    SA.$("chat").classList.remove("hidden");
    if (scope) { SA.$("chat-scope").value = scope; }
    SA.$("chat-q").focus();
  }

  // renderAnswer separa los bloques ``` del texto: el texto va como párrafo y el código como
  // <pre> marcado como no verificado, con un único botón "Copiar".
  function renderAnswer(box, text) {
    SA.clear(box);
    var parts = text.split("```");
    parts.forEach(function (p, i) {
      if (i % 2 === 0) { if (p.trim()) { box.appendChild(el("div", { text: p })); } return; }
      var code = p.replace(/^[a-zA-Z0-9_-]*\n/, "");
      box.appendChild(el("div", {}, el("div", { class: "unverified", text: "Sugerido por la IA, no verificado" }), el("pre", { text: code }),
        el("button", { type: "button", class: "copy", text: "Copiar", onclick: function () { SA.copy(code); } })));
    });
  }

  // recent devuelve el final del historial que entra en 48 000 caracteres (la consola lo recorta
  // además al presupuesto de contexto del YAML).
  function recent() {
    var out = [], size = 0;
    for (var i = history.length - 1; i >= 0 && out.length < 12; i--) {
      size += history[i].content.length;
      if (size > 48000) { break; }
      out.unshift(history[i]);
    }
    return out;
  }

  function ask(ev) {
    ev.preventDefault();
    var q = SA.$("chat-q").value.trim();
    if (!q || !S.report) { return; }
    var scope = SA.$("chat-scope").value;
    var body = { scope: scope, id: S.report.id, question: q, history: recent(), include_inspect: SA.$("chat-live").checked };
    if (scope !== "report") {
      if (!S.current || !S.current.row) { SA.notice("Abra un hallazgo para preguntar por él.", "danger"); return; }
      body.fp = S.current.row.fp;
      if (scope === "fix") { if (!S.current.fix) { SA.notice("Ese hallazgo no tiene una solución en el plan.", "danger"); return; } body.fix_id = S.current.fix.id; delete body.fp; }
    }
    if (scope === "report") { body.include_inspect = false; }
    var log = SA.$("chat-log");
    log.appendChild(el("div", { class: "msg-user", text: q }));
    var ans = el("div", { class: "msg-ai", text: "…" });
    var sent = el("details", {}, el("summary", { text: "Datos enviados" }), el("pre", { text: "" }));
    log.appendChild(ans); log.appendChild(sent);
    SA.$("chat-q").value = "";
    var text = "";
    SA.api("/api/ai/ask", { method: "POST", body: body, raw: true }).then(function (r) {
      if (!r.ok) { return r.json().then(function (j) { throw new Error(j.message || ("Error " + r.status)); }); }
      var reader = r.body.getReader(), dec = new TextDecoder(), buf = "";
      function pump() {
        return reader.read().then(function (res) {
          if (res.done) { return; }
          buf += dec.decode(res.value, { stream: true });
          var idx;
          while ((idx = buf.indexOf("\n\n")) >= 0) {
            var chunk = buf.slice(0, idx); buf = buf.slice(idx + 2);
            var evName = "", data = "";
            chunk.split("\n").forEach(function (l) {
              if (l.indexOf("event: ") === 0) { evName = l.slice(7); }
              if (l.indexOf("data: ") === 0) { data += l.slice(6); }
            });
            var v = null;
            try { v = JSON.parse(data); } catch (e) { v = data; }
            if (evName === "sent") { sent.lastChild.textContent = JSON.stringify(v, null, 2); }
            if (evName === "delta") { text += v; renderAnswer(ans, text); log.scrollTop = log.scrollHeight; }
            if (evName === "error") { ans.appendChild(el("div", { class: "msg-err", text: "Error: " + (v && v.message ? v.message : v) })); }
          }
          return pump();
        });
      }
      return pump();
    }).then(function () {
      history.push({ role: "user", content: q });
      if (text) { history.push({ role: "assistant", content: text }); }
    }).catch(function (e) { ans.textContent = ""; ans.appendChild(el("div", { class: "msg-err", text: e.message })); });
  }

  function init() {
    if (!S.session.ai) { return; }
    SA.$("btn-chat").classList.remove("hidden");
    SA.$("btn-chat").addEventListener("click", function () { openFor(); });
    SA.$("chat-close").addEventListener("click", function () { SA.$("chat").classList.add("hidden"); });
    SA.$("chat-form").addEventListener("submit", ask);
    SA.$("chat-export").addEventListener("click", function () {
      SA.download("conversacion-ia.json", "application/json", JSON.stringify(history, null, 2));
    });
    if (S.session.ai.remote) {
      var b = SA.$("remote-banner");
      b.classList.remove("hidden");
      b.textContent = "Los datos de las consultas a la IA salen de este equipo hacia " + S.session.ai.host + " (con los secretos enmascarados).";
    }
    status();
    setInterval(status, 60000);
  }

  return { init: init, openFor: openFor };
})();
