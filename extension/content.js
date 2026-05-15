// HorizonPass content script.
//
// Scans the page for username + password fields, then attaches a small
// HorizonPass badge to the password input. Clicking the badge asks the
// background service worker for matching entries and, on selection,
// injects values into the detected fields.
//
// We deliberately do not auto-fill on page load — that's a common attack
// surface for invisible-form credential exfiltration. The user must click.

(function () {
  "use strict";
  if (window.__hpInstalled) return;
  window.__hpInstalled = true;

  const BADGE_ATTR = "data-hp-badge";

  function isPasswordField(el) {
    return (
      el instanceof HTMLInputElement &&
      (el.type === "password" ||
        (el.getAttribute("autocomplete") || "").includes("current-password"))
    );
  }

  /**
   * Best-effort: pick the username field most likely paired with `pwEl`.
   * Looks backwards through previous form inputs for one whose autocomplete
   * or name suggests "username" / "email".
   */
  function findUsernameField(pwEl) {
    const form = pwEl.form;
    const inputs = form
      ? Array.from(form.querySelectorAll("input"))
      : Array.from(document.querySelectorAll("input"));
    const pwIdx = inputs.indexOf(pwEl);
    for (let i = pwIdx - 1; i >= 0; i--) {
      const cand = inputs[i];
      if (!(cand instanceof HTMLInputElement)) continue;
      const ac = (cand.getAttribute("autocomplete") || "").toLowerCase();
      const name = (cand.name || "").toLowerCase();
      const t = (cand.type || "").toLowerCase();
      if (
        ac.includes("username") ||
        ac.includes("email") ||
        name.includes("user") ||
        name.includes("email") ||
        name.includes("login") ||
        t === "email"
      ) {
        return cand;
      }
      if (t === "text") return cand; // last-resort
    }
    return null;
  }

  function attachBadge(pwEl) {
    if (pwEl.hasAttribute(BADGE_ATTR)) return;
    pwEl.setAttribute(BADGE_ATTR, "1");

    const badge = document.createElement("button");
    badge.type = "button";
    badge.textContent = "HP";
    badge.title = "HorizonPass — show matching credentials";
    Object.assign(badge.style, {
      position: "absolute",
      zIndex: "2147483647",
      width: "22px",
      height: "22px",
      lineHeight: "22px",
      padding: "0",
      margin: "0",
      borderRadius: "4px",
      border: "1px solid #2b7",
      background: "#0e1a14",
      color: "#3fa",
      fontFamily: "monospace",
      fontSize: "11px",
      fontWeight: "bold",
      cursor: "pointer",
    });

    function place() {
      const r = pwEl.getBoundingClientRect();
      badge.style.top = `${window.scrollY + r.top + (r.height - 22) / 2}px`;
      badge.style.left = `${window.scrollX + r.right - 26}px`;
    }
    place();
    document.body.appendChild(badge);

    window.addEventListener("scroll", place, { passive: true });
    window.addEventListener("resize", place, { passive: true });

    badge.addEventListener("click", async (e) => {
      e.preventDefault();
      e.stopPropagation();
      await openSuggestions(pwEl, badge);
    });
  }

  let activePanel = null;
  async function openSuggestions(pwEl, badge) {
    if (activePanel) {
      activePanel.remove();
      activePanel = null;
      return;
    }
    const domain = location.hostname;
    const resp = await chrome.runtime.sendMessage({ op: "lookup", domain });
    const panel = document.createElement("div");
    Object.assign(panel.style, {
      position: "absolute",
      zIndex: "2147483647",
      background: "#0e1a14",
      color: "#cfd",
      border: "1px solid #2b7",
      borderRadius: "4px",
      padding: "4px 0",
      minWidth: "240px",
      fontFamily: "monospace",
      fontSize: "12px",
      boxShadow: "0 4px 12px rgba(0,0,0,0.4)",
    });
    const r = badge.getBoundingClientRect();
    panel.style.top = `${window.scrollY + r.bottom + 4}px`;
    panel.style.left = `${window.scrollX + r.left - 200}px`;

    if (!resp?.ok) {
      panel.textContent =
        resp?.error === "locked"
          ? "HorizonPass is locked — open the popup to unlock."
          : `Error: ${resp?.error || "unknown"}`;
      panel.style.padding = "8px";
    } else {
      const entries = resp.data?.entries || [];
      if (entries.length === 0) {
        const empty = document.createElement("div");
        empty.textContent = `No entries for ${domain}`;
        empty.style.padding = "8px";
        panel.appendChild(empty);
      } else {
        for (const e of entries) {
          const row = document.createElement("button");
          row.type = "button";
          Object.assign(row.style, {
            display: "block",
            width: "100%",
            textAlign: "left",
            background: "transparent",
            color: "inherit",
            border: "0",
            padding: "6px 10px",
            cursor: "pointer",
            font: "inherit",
          });
          row.textContent = `${e.title || "(untitled)"}  —  ${e.username}`;
          row.addEventListener("mouseenter", () => (row.style.background = "#1a2b22"));
          row.addEventListener("mouseleave", () => (row.style.background = "transparent"));
          row.addEventListener("click", () => {
            fillCredentials(pwEl, e.username, e.password);
            panel.remove();
            activePanel = null;
          });
          panel.appendChild(row);
        }
      }
    }
    document.body.appendChild(panel);
    activePanel = panel;
    setTimeout(() => {
      const off = (ev) => {
        if (!panel.contains(ev.target) && ev.target !== badge) {
          panel.remove();
          activePanel = null;
          document.removeEventListener("mousedown", off, true);
        }
      };
      document.addEventListener("mousedown", off, true);
    }, 0);
  }

  function fillCredentials(pwEl, username, password) {
    const userEl = findUsernameField(pwEl);
    if (userEl && typeof username === "string") {
      setNativeValue(userEl, username);
    }
    if (typeof password === "string") {
      setNativeValue(pwEl, password);
    }
  }

  /** Bypasses React/Vue/etc.'s synthetic value setter caching. */
  function setNativeValue(el, value) {
    const proto = Object.getPrototypeOf(el);
    const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
    if (setter) setter.call(el, value);
    else el.value = value;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function scan() {
    for (const el of document.querySelectorAll("input")) {
      if (isPasswordField(el)) attachBadge(el);
    }
  }

  scan();
  const obs = new MutationObserver(() => scan());
  obs.observe(document.documentElement, { subtree: true, childList: true });
})();
