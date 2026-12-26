// The console's one script (TASK-044; ADR-004 §8, §9; Amendment 6). Every page works
// without it. It writes no markup (textContent only), makes no request, stores nothing,
// and runs under the console's CSP unchanged: script-src 'self', connect-src 'none',
// require-trusted-types-for 'script'. Its two jobs:
//
// 1. A decision form is sent once: on submit its button is disabled and says what the
//    server put in its data-sending attribute ("Enviando…" / "Sending…"). A second
//    submit of the same page does nothing.
// 2. The session notice: the server wrote how many seconds the session has left
//    (data-seconds-left) and how long before the end to warn (data-show-before). One timer
//    unhides the notice, whose form is the existing "stay signed in" POST. Nothing is
//    extended by the script, and nothing is asked of the server.
(function () {
  "use strict";

  function guardDecisionForms() {
    var forms = document.querySelectorAll("form[data-decision]");
    Array.prototype.forEach.call(forms, function (form) {
      var button = form.querySelector("button[type=submit]");
      var label = button === null ? "" : button.textContent;
      form.addEventListener("submit", function (event) {
        if (form.getAttribute("data-sent") === "1") {
          event.preventDefault();
          return;
        }
        form.setAttribute("data-sent", "1");
        if (button !== null) {
          var sending = button.getAttribute("data-sending");
          if (sending !== null) {
            button.textContent = sending;
          }
          button.disabled = true;
          button.setAttribute("aria-disabled", "true");
        }
      });
      // A page restored from the back-forward cache is a page read earlier: it says what
      // it said then, and the gateway judges a second decision (409, never a second one).
      window.addEventListener("pageshow", function (event) {
        if (event.persisted && button !== null) {
          form.removeAttribute("data-sent");
          button.textContent = label;
          button.disabled = false;
          button.removeAttribute("aria-disabled");
        }
      });
    });
  }

  function scheduleSessionNotice() {
    var notice = document.getElementById("session-notice");
    if (notice === null) {
      return;
    }
    var left = parseInt(notice.getAttribute("data-seconds-left") || "", 10);
    var before = parseInt(notice.getAttribute("data-show-before") || "", 10);
    if (!(left >= 0) || !(before >= 0)) {
      return;
    }
    var delay = Math.max(0, left - before) * 1000;
    window.setTimeout(function () {
      notice.hidden = false;
    }, delay);
  }

  guardDecisionForms();
  scheduleSessionNotice();
})();
