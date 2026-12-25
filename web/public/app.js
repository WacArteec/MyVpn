// Small progressive enhancements: copy-to-clipboard, confirmations, and the
// toast that fades out on its own. Everything here is optional — the panel
// works without JavaScript except for the htmx swaps.
(function () {
  "use strict";

  function copy(text, button) {
    var done = function () {
      var label = button.textContent;
      button.textContent = "Скопировано";
      window.setTimeout(function () { button.textContent = label; }, 1400);
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, function () { fallback(text, done); });
      return;
    }
    fallback(text, done);
  }

  function fallback(text, done) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try { document.execCommand("copy"); done(); } catch (e) { /* nothing to do */ }
    document.body.removeChild(area);
  }

  document.addEventListener("click", function (event) {
    var button = event.target.closest("[data-copy]");
    if (button) {
      var source = button.getAttribute("data-copy");
      var node = source ? document.querySelector(source) : button.parentElement.querySelector(".code");
      if (node) {
        copy(node.textContent.trim(), button);
        event.preventDefault();
      }
      return;
    }
    var confirmable = event.target.closest("[data-confirm]");
    if (confirmable && !window.confirm(confirmable.getAttribute("data-confirm"))) {
      event.preventDefault();
      event.stopPropagation();
    }
  });

  window.setTimeout(function () {
    document.querySelectorAll(".toast").forEach(function (toast) {
      toast.style.transition = "opacity 400ms ease";
      toast.style.opacity = "0";
      window.setTimeout(function () { toast.remove(); }, 450);
    });
  }, 4000);
})();
