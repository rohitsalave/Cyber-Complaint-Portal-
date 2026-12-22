/* Shared Cyber Cell Portal client helpers — zero HTML5 pattern / regex usage */
(function () {
  "use strict";

  // -------------------------------------------------------------------------
  // 1. Day / Night Theme Toggle (Right Corner, Persisted in localStorage)
  // -------------------------------------------------------------------------
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem("cybercell_theme", theme);
    } catch (_err) {
      // ignore
    }
    const labelEl = document.getElementById("theme-toggle-label");
    const iconEl = document.getElementById("theme-toggle-icon");
    if (labelEl) {
      labelEl.textContent = theme === "dark" ? "Day Mode" : "Night Mode";
    }
    if (iconEl) {
      iconEl.textContent = theme === "dark" ? "\u2600" : "\u263E";
    }
    // Notify interactive charts to repaint with updated theme tokens
    window.dispatchEvent(new CustomEvent("cybercell:theme-change", { detail: { theme } }));
  }

  function initThemeToggle() {
    const btn = document.getElementById("theme-toggle-btn");
    const current = document.documentElement.getAttribute("data-theme") || "light";
    applyTheme(current);
    if (btn) {
      btn.addEventListener("click", () => {
        const nowTheme = document.documentElement.getAttribute("data-theme") || "light";
        applyTheme(nowTheme === "dark" ? "light" : "dark");
      });
    }
  }

  // -------------------------------------------------------------------------
  // 2. Idle-Aware 10-Minute Session Timer
  //    Timer stays PAUSED ("Session Active") while hovering/moving/working,
  //    and starts counting down 10:00 -> 00:00 only after 5s of no activity.
  // -------------------------------------------------------------------------
  function initIdleSessionTimer() {
    const timerPill = document.getElementById("session-timer");
    const timerText = document.getElementById("session-timer-text");
    const timerPrefix = document.getElementById("session-timer-prefix");
    if (!timerPill || !timerText) return;

    const totalSeconds = parseInt(timerPill.dataset.duration || "600", 10);
    const IDLE_GRACE_MS = 5000; // Start visible countdown after 5s without activity
    const HEARTBEAT_THROTTLE_MS = 15000;

    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
    const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

    let lastActivity = Date.now();
    let lastHeartbeat = Date.now();
    try {
      localStorage.setItem("cybercell_last_activity", String(lastActivity));
    } catch (_err) {
      // ignore
    }

    function formatMMSS(sec) {
      const m = Math.floor(sec / 60);
      const s = sec % 60;
      return String(m).padStart(2, "0") + ":" + String(s).padStart(2, "0");
    }

    function sendHeartbeat() {
      const now = Date.now();
      if (now - lastHeartbeat < HEARTBEAT_THROTTLE_MS) return;
      lastHeartbeat = now;
      if (!csrfToken) return;
      fetch("/api/session-heartbeat", {
        method: "POST",
        headers: { "X-CSRF-Token": csrfToken },
        cache: "no-store",
      })
        .then((res) => {
          if (res.status === 401) {
            window.location.href = "/";
          }
        })
        .catch(() => {});
    }

    function markActive() {
      lastActivity = Date.now();
      try {
        localStorage.setItem("cybercell_last_activity", String(lastActivity));
      } catch (_err) {
        // ignore
      }
      renderState();
      sendHeartbeat();
    }

    function renderState() {
      const idleMs = Date.now() - lastActivity;
      timerPill.classList.remove("active", "warn", "counting");

      if (idleMs < IDLE_GRACE_MS) {
        timerPill.classList.add("active");
        if (timerPrefix) timerPrefix.textContent = "Active";
        timerText.textContent = "Timer Paused";
        timerPill.title = "Activity detected — idle session timer is paused.";
        return;
      }

      const elapsedAfterGrace = Math.floor((idleMs - IDLE_GRACE_MS) / 1000);
      const remaining = Math.max(0, totalSeconds - elapsedAfterGrace);

      if (remaining <= 0) {
        if (timerPrefix) timerPrefix.textContent = "Idle";
        timerText.textContent = "00:00";
        window.location.href = "/logout";
        return;
      }

      timerPill.classList.add(remaining <= 120 ? "warn" : "counting");
      if (timerPrefix) timerPrefix.textContent = "Idle";
      timerText.textContent = formatMMSS(remaining);
      timerPill.title = "No activity detected — session expires when countdown reaches 00:00.";
    }

    const activityEvents = [
      "mousemove",
      "mouseenter",
      "mousedown",
      "click",
      "keydown",
      "scroll",
      "touchstart",
      "input",
      "change",
      "wheel",
    ];
    activityEvents.forEach((evtName) => {
      document.addEventListener(evtName, markActive, { passive: true, capture: true });
    });

    // Cross-tab activity sync: activity in another tab resets this tab's idle timer too
    window.addEventListener("storage", (e) => {
      if (e.key === "cybercell_last_activity" && e.newValue) {
        const ts = parseInt(e.newValue, 10);
        if (!Number.isNaN(ts) && ts > lastActivity) {
          lastActivity = ts;
          renderState();
        }
      }
    });

    // Check server session validity when returning to a tab
    window.addEventListener("focus", () => {
      fetch("/api/session-status", { cache: "no-store" })
        .then((res) => res.json())
        .then((data) => {
          if (!data.authenticated) {
            window.location.href = "/";
          }
        })
        .catch(() => {});
    });

    renderState();
    setInterval(renderState, 1000);
  }

  // -------------------------------------------------------------------------
  // 3. Copy Tracking ID Helper
  // -------------------------------------------------------------------------
  function initCopyButtons() {
    document.querySelectorAll("[data-copy]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const text = btn.getAttribute("data-copy") || "";
        const orig = btn.textContent;
        try {
          await navigator.clipboard.writeText(text);
          btn.textContent = "Copied";
          setTimeout(() => {
            btn.textContent = orig;
          }, 1400);
        } catch (_err) {
          btn.textContent = text;
        }
      });
    });
  }

  // -------------------------------------------------------------------------
  // 4. Shared Explicit Validation Helpers (No regex / HTML5 pattern attrs)
  // -------------------------------------------------------------------------
  const FORBIDDEN_SCRIPT_TOKENS = [
    "<script",
    "</script",
    "javascript:",
    "vbscript:",
    "data:text/html",
    "<iframe",
    "<object",
    "<embed",
    "<svg",
    "<img",
    "<link",
    "<style",
    "<meta",
    "onerror=",
    "onload=",
    "onclick=",
    "onmouseover=",
    "onfocus=",
    "onblur=",
    "onsubmit=",
    "onchange=",
    "oninput=",
    "document.cookie",
    "document.write",
    "window.location",
    "eval(",
    "alert(",
    "prompt(",
    "confirm(",
    "expression(",
  ];

  const ALLOWED_EXTENSIONS = [".png", ".jpg", ".jpeg", ".webp", ".pdf"];
  const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

  function hasScriptOrHtml(val) {
    if (!val) return false;
    const lower = val.toLowerCase();
    if (lower.includes("<") || lower.includes(">") || val.includes("\0")) return true;
    for (const token of FORBIDDEN_SCRIPT_TOKENS) {
      if (lower.includes(token)) return true;
    }
    return false;
  }

  function isDigitsOnly(val) {
    if (!val) return false;
    for (let i = 0; i < val.length; i++) {
      const code = val.charCodeAt(i);
      if (code < 48 || code > 57) return false;
    }
    return true;
  }

  function isSafeFullName(val) {
    for (let i = 0; i < val.length; i++) {
      const ch = val[i];
      const code = ch.charCodeAt(0);
      const isLetter =
        (code >= 65 && code <= 90) ||
        (code >= 97 && code <= 122);
      if (!isLetter && ch !== " " && ch !== "." && ch !== "-" && ch !== "'") return false;
    }
    return true;
  }

  function digitsOnlyMax10(raw) {
    let out = "";
    for (let i = 0; i < raw.length; i++) {
      const code = raw.charCodeAt(i);
      if (code >= 48 && code <= 57) {
        out += raw[i];
        if (out.length === 10) break;
      }
    }
    return out;
  }

  function attachMobileGuard(inputEl, counterEl, onValidChange) {
    if (!inputEl) return;
    function sync() {
      const cleaned = digitsOnlyMax10(inputEl.value);
      if (inputEl.value !== cleaned) inputEl.value = cleaned;
      if (counterEl) counterEl.textContent = cleaned.length + "/10";
      const err = validateMobile(cleaned);
      setFieldState(inputEl, err, err ? null : "Valid 10-digit Phone ID");
      if (onValidChange) onValidChange(cleaned, err);
    }
    inputEl.addEventListener("keydown", (e) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      const navKeys = ["Backspace", "Delete", "ArrowLeft", "ArrowRight", "Tab", "Home", "End", "Enter"];
      if (navKeys.includes(e.key)) return;
      if (e.key.length === 1 && (e.key < "0" || e.key > "9")) {
        e.preventDefault();
        return;
      }
      const hasSelection = (inputEl.selectionEnd || 0) > (inputEl.selectionStart || 0);
      if (e.key.length === 1 && inputEl.value.length >= 10 && !hasSelection) {
        e.preventDefault();
      }
    });
    inputEl.addEventListener("beforeinput", (e) => {
      if (e.inputType === "insertText" || e.inputType === "insertFromPaste") {
        const hasSelection = (inputEl.selectionEnd || 0) > (inputEl.selectionStart || 0);
        if (!hasSelection && inputEl.value.length >= 10) {
          e.preventDefault();
          return;
        }
        if (e.data && e.inputType === "insertText" && !isDigitsOnly(e.data)) {
          e.preventDefault();
        }
      }
    });
    inputEl.addEventListener("paste", (e) => {
      e.preventDefault();
      const pasted = (e.clipboardData || window.clipboardData).getData("text") || "";
      const start = inputEl.selectionStart || 0;
      const end = inputEl.selectionEnd || 0;
      inputEl.value = digitsOnlyMax10(
        inputEl.value.slice(0, start) + pasted + inputEl.value.slice(end)
      );
      sync();
    });
    inputEl.addEventListener("input", sync);
    inputEl.addEventListener("change", sync);
  }

  function validateMobile(val) {
    const s = (val || "").trim();
    if (hasScriptOrHtml(s)) return "Phone number cannot contain HTML or script code.";
    if (!s) return "10-digit phone number is required.";
    if (!isDigitsOnly(s)) return "Phone number must contain digits only (0-9).";
    if (!"6789".includes(s[0])) {
      return "Phone number must start with 6, 7, 8, or 9.";
    }
    if (s.length !== 10) {
      return "Phone number must be exactly 10 digits (" + s.length + "/10).";
    }
    return null;
  }

  function validateFullName(val) {
    const s = (val || "").trim();
    if (hasScriptOrHtml(s)) return "Full name cannot contain HTML tags or script code.";
    if (!s) return "Full name is required.";
    if (s.length < 2 || s.length > 60) {
      return "Full name must be between 2 and 60 characters.";
    }
    if (!isSafeFullName(s)) {
      return "Full name may only use letters, spaces, dots, hyphens, or apostrophes.";
    }
    return null;
  }

  function validateIncidentDate(val, maxDateIso) {
    const s = (val || "").trim();
    if (hasScriptOrHtml(s)) return "Incident date cannot contain HTML or script code.";
    if (!s) return "Please select an incident date from the calendar.";
    if (maxDateIso && s > maxDateIso) return "Incident date cannot be in the future.";
    return null;
  }

  function validateIncidentTime(val) {
    const s = (val || "").trim();
    if (!s) return null; // Optional field
    if (hasScriptOrHtml(s)) return "Time cannot contain HTML or script code.";
    const parts = s.split(":");
    if (parts.length !== 2 || parts[0].length !== 2 || parts[1].length !== 2) {
      return "Use 24-hour HH:MM format (e.g. 09:30 or 18:45), or leave blank.";
    }
    if (!isDigitsOnly(parts[0]) || !isDigitsOnly(parts[1])) {
      return "Time must contain digits in HH:MM format (e.g. 14:30).";
    }
    const hh = parseInt(parts[0], 10);
    const mm = parseInt(parts[1], 10);
    if (hh < 0 || hh > 23 || mm < 0 || mm > 59) {
      return "Hours must be 00-23 and minutes must be 00-59.";
    }
    return null;
  }

  function validateEmail(val, required) {
    const s = (val || "").trim();
    if (hasScriptOrHtml(s)) return "Email cannot contain HTML or script code.";
    if (!s) return required ? "Email address is required for case updates." : null;
    if (s.includes(" ")) return "Email cannot contain spaces.";
    const parts = s.split("@");
    if (parts.length !== 2 || !parts[0] || !parts[1] || !parts[1].includes(".")) {
      return "Enter a valid email address (for example: name@example.com).";
    }
    if (parts[1].startsWith(".") || parts[1].endsWith(".") || parts[1].includes("..")) {
      return "Enter a valid email domain.";
    }
    return null;
  }

  function evaluatePassword(pw) {
    let hasUpper = false;
    let hasLower = false;
    let hasDigit = false;
    let hasSpecial = false;
    for (let i = 0; i < pw.length; i++) {
      const c = pw[i];
      const code = pw.charCodeAt(i);
      if (code >= 65 && code <= 90) hasUpper = true;
      else if (code >= 97 && code <= 122) hasLower = true;
      else if (code >= 48 && code <= 57) hasDigit = true;
      else if (c.trim() !== "") hasSpecial = true;
    }
    return {
      len: pw.length >= 10 && pw.length <= 128,
      upper: hasUpper,
      lower: hasLower,
      digit: hasDigit,
      special: hasSpecial,
      noScript: !hasScriptOrHtml(pw),
    };
  }

  function validateSafeText(val, label, required, minLen, maxLen) {
    const s = (val || "").trim();
    if (hasScriptOrHtml(s)) {
      return label + " cannot contain HTML tags, angle brackets, or script code.";
    }
    if (required && !s) return label + " is required.";
    if (s && minLen && s.length < minLen) {
      return label + " must be at least " + minLen + " characters.";
    }
    if (maxLen && s.length > maxLen) {
      return label + " must be " + maxLen + " characters or fewer.";
    }
    return null;
  }

  function validateEvidenceFile(fileInput) {
    const files = fileInput && fileInput.files ? fileInput.files : [];
    if (!files.length) {
      return "Digital evidence attachment is mandatory (image or PDF, max 10 MB).";
    }
    const file = files[0];
    const name = (file.name || "").trim();
    if (hasScriptOrHtml(name)) {
      return "Filename contains unsafe characters or script tokens.";
    }
    const dotCount = name.split(".").length - 1;
    if (dotCount === 0) {
      return "File must include an extension (.png, .jpg, .jpeg, .webp, or .pdf).";
    }
    if (dotCount > 1) {
      return "Double extensions are blocked. Use a single extension (e.g. evidence.pdf).";
    }
    const lastDot = name.lastIndexOf(".");
    const stem = name.slice(0, lastDot);
    const ext = name.slice(lastDot).toLowerCase();
    if (!stem) return "Filename cannot be empty before the extension.";
    if (!ALLOWED_EXTENSIONS.includes(ext)) {
      return "Only images (.png, .jpg, .jpeg, .webp) and PDF (.pdf) are allowed.";
    }
    if (file.size === 0) return "Selected file is empty.";
    if (file.size > MAX_UPLOAD_BYTES) {
      return "File exceeds the 10 MB limit (" + (file.size / (1024 * 1024)).toFixed(2) + " MB).";
    }
    return null;
  }

  function setFieldState(inputEl, errorMsg, okMsg) {
    if (!inputEl) return true;
    const fb = document.querySelector('.field-feedback[data-for="' + inputEl.id + '"]');
    inputEl.classList.remove("is-valid", "is-invalid");
    if (fb) fb.classList.remove("is-valid", "is-invalid");

    if (errorMsg) {
      inputEl.classList.add("is-invalid");
      if (fb) {
        fb.textContent = "\u2716 " + errorMsg;
        fb.classList.add("is-invalid");
      }
      return false;
    }

    if (okMsg) {
      inputEl.classList.add("is-valid");
      if (fb) {
        fb.textContent = "\u2714 " + okMsg;
        fb.classList.add("is-valid");
      }
    } else if (fb) {
      fb.textContent = "";
    }
    return true;
  }

  window.CyberPortal = {
    hasScriptOrHtml,
    validateMobile,
    validateFullName,
    attachMobileGuard,
    digitsOnlyMax10,
    validateIncidentDate,
    validateIncidentTime,
    validateEmail,
    evaluatePassword,
    validateSafeText,
    validateEvidenceFile,
    setFieldState,
    isDigitsOnly,
  };

  document.addEventListener("DOMContentLoaded", () => {
    initThemeToggle();
    initIdleSessionTimer();
    initCopyButtons();
  });
})();
