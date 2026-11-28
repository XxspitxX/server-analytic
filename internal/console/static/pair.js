// Emparejamiento: el código solo aparece en la terminal de quien inició la consola.
"use strict";
(function () {
  var form = document.getElementById("pair-form");
  var msg = document.getElementById("pair-msg");
  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var code = document.getElementById("code").value.trim();
    msg.textContent = "";
    fetch("/pair", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code: code }), credentials: "same-origin" })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
      .then(function (res) {
        if (res.ok) { location.replace("/"); return; }
        msg.textContent = res.j.message || "Código incorrecto.";
      })
      .catch(function () { msg.textContent = "No se pudo contactar con la consola: ¿sigue abierta en la terminal?"; });
  });
})();
