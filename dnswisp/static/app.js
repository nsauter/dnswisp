/* dnswisp admin UI: theme preference and optional copy buttons. */(function () {
  "use strict";

  var STORAGE_KEY = "dnswisp-theme";

  function preferredTheme() {
    try {
      var stored = window.localStorage.getItem(STORAGE_KEY);
      if (stored === "light" || stored === "dark") {
        return stored;
      }
    } catch (error) {
      /* localStorage may be unavailable; keep the dark default. */
    }
    return "dark";
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    var button = document.querySelector("[data-theme-toggle]");
    if (button) {
      button.setAttribute("aria-pressed", theme === "dark" ? "true" : "false");
      button.setAttribute(
        "aria-label",
        theme === "dark" ? "Switch to light appearance" : "Switch to dark appearance"
      );
    }
  }

  applyTheme(preferredTheme());

  document.addEventListener("DOMContentLoaded", function () {
    var toggle = document.querySelector("[data-theme-toggle]");
    if (toggle) {
      toggle.hidden = false;
      applyTheme(preferredTheme());
      toggle.addEventListener("click", function () {
        var next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
        try {
          window.localStorage.setItem(STORAGE_KEY, next);
        } catch (error) {
          /* ignore */
        }
        applyTheme(next);
      });
    }

    var ipLists = document.querySelectorAll("[data-ip-list]");
    Array.prototype.forEach.call(ipLists, function (list) {
      var rows = list.querySelector("[data-ip-rows]");
      var add = list.querySelector("[data-add-ip]");
      if (!rows || !add) {
        return;
      }
      var bindRemove = function (row) {
        var remove = row.querySelector("[data-remove-ip]");
        if (!remove) {
          return;
        }
        remove.addEventListener("click", function () {
          if (rows.children.length > 1) {
            row.remove();
          } else {
            var input = row.querySelector("input");
            if (input) {
              input.value = "";
            }
          }
        });
      };
      Array.prototype.forEach.call(rows.children, bindRemove);
      add.addEventListener("click", function () {
        var row = rows.firstElementChild.cloneNode(true);
        var input = row.querySelector("input");
        if (input) {
          input.value = "";
          input.focus();
        }
        bindRemove(row);
        rows.appendChild(row);
      });
    });

    var roleSelect = document.querySelector("[data-role-select]");
    var zoneAssignment = document.querySelector("[data-zone-assignment]");
    if (roleSelect && zoneAssignment) {
      var syncZoneAssignment = function () {
        var isAdmin = roleSelect.value === "admin";
        zoneAssignment.hidden = isAdmin;
        var inputs = zoneAssignment.querySelectorAll("input");
        Array.prototype.forEach.call(inputs, function (input) {
          input.disabled = isAdmin;
        });
      };
      roleSelect.addEventListener("change", syncZoneAssignment);
      syncZoneAssignment();
    }

    var copyButtons = document.querySelectorAll("[data-copy]");
    Array.prototype.forEach.call(copyButtons, function (button) {
      button.addEventListener("click", function () {
        var target = document.querySelector(button.getAttribute("data-copy"));
        if (!target || !navigator.clipboard) {
          return;
        }
        navigator.clipboard.writeText(target.textContent.trim()).then(
          function () {
            var original = button.textContent;
            button.textContent = "Copied";
            window.setTimeout(function () {
              button.textContent = original;
            }, 1600);
          },
          function () {
            /* clipboard blocked: the value stays visible for manual copying */
          }
        );
      });
    });
  });
})();
