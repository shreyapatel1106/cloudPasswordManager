/* ══════════════════════════════════════════════════════════
   CloudPasswordManager – main.js
   Handles: eye toggle, strength meter, sidebar, session warn
══════════════════════════════════════════════════════════ */

/* ── Show / Hide password (auth forms) ─────────────────── */
document.addEventListener("click", function (e) {
  const btn = e.target.closest(".eye-btn[data-target]");
  if (!btn) return;
  const input = document.getElementById(btn.dataset.target);
  if (!input) return;
  const icon = btn.querySelector("i");
  if (input.type === "password") {
    input.type     = "text";
    icon.className = "bi bi-eye-slash-fill";
  } else {
    input.type     = "password";
    icon.className = "bi bi-eye-fill";
  }
});

/* ── Password strength meter ────────────────────────────── */
function updateStrength(pw) {
  const bar   = document.getElementById("strengthBar");
  const label = document.getElementById("strengthLabel");
  if (!bar || !label) return;

  let score = 0;
  if (pw.length >= 8)               score++;
  if (pw.length >= 12)              score++;
  if (/[A-Z]/.test(pw))             score++;
  if (/[a-z]/.test(pw))             score++;
  if (/[0-9]/.test(pw))             score++;
  if (/[^A-Za-z0-9]/.test(pw))      score++;

  const levels = [
    { w: "0%",   bg: "transparent", txt: "" },
    { w: "20%",  bg: "#ff4e6a",     txt: "⚠ Very Weak" },
    { w: "40%",  bg: "#ff8c42",     txt: "⚠ Weak" },
    { w: "60%",  bg: "#f7b731",     txt: "◑ Fair" },
    { w: "80%",  bg: "#00c9a7",     txt: "✓ Strong" },
    { w: "100%", bg: "#5b6af0",     txt: "✦ Very Strong" },
  ];

  const lvl           = levels[Math.min(score, 5)];
  bar.style.width      = lvl.w;
  bar.style.background = lvl.bg;
  label.textContent    = lvl.txt;
  label.style.color    = lvl.bg;
}

/* ── Attach strength meter on DOMContentLoaded ──────────── */
document.addEventListener("DOMContentLoaded", function () {

  /* Attach to register page password field */
  const regPw = document.getElementById("regPw");
  if (regPw) {
    regPw.addEventListener("input", () => updateStrength(regPw.value));
  }

  /* Attach to add/edit page password field */
  const entryPw = document.getElementById("entryPw");
  if (entryPw) {
    entryPw.addEventListener("input", () => updateStrength(entryPw.value));
    /* Trigger once on load (edit mode pre-fill) */
    if (entryPw.value) updateStrength(entryPw.value);
  }

  /* ── Mobile sidebar toggle ────────────────────────────── */
  const hamburger = document.getElementById("hamburger");
  const sidebar   = document.getElementById("sidebar");
  if (hamburger && sidebar) {
    hamburger.addEventListener("click", () => sidebar.classList.toggle("open"));
    document.addEventListener("click", (e) => {
      if (!sidebar.contains(e.target) && !hamburger.contains(e.target)) {
        sidebar.classList.remove("open");
      }
    });
  }

  /* ── Session timeout warning ──────────────────────────── */
  const SESSION_MIN    = 30;   // keep in sync with .env SESSION_TIMEOUT
  const WARN_BEFORE_S  = 60;   // warn 60 s before expiry

  if (document.getElementById("sidebar")) {          // only on app pages
    const warnMs = (SESSION_MIN * 60 - WARN_BEFORE_S) * 1000;

    if (warnMs > 0) {
      setTimeout(() => {
        showToast("⏱ Session expires in 1 minute. Save your work.", "warn");
      }, warnMs);
    }

    setTimeout(() => {
      window.location.href = "/logout";
    }, SESSION_MIN * 60 * 1000);
  }

});

/* ── Toast notification ─────────────────────────────────── */
function showToast(msg, type = "info") {
  const t = document.createElement("div");
  const borderColor = type === "warn"    ? "#f7b731"
                    : type === "success" ? "#00c9a7"
                    : "#5b6af0";
  t.style.cssText = `
    position:fixed; bottom:1.4rem; right:1.4rem;
    background:#161b27; border:1px solid ${borderColor};
    color:#dde3f0; padding:.8rem 1.1rem;
    border-radius:10px; font-size:.87rem;
    box-shadow:0 8px 28px rgba(0,0,0,.5);
    z-index:9999; max-width:300px;
    animation:fadeInUp .22s ease;
  `;
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => {
    t.style.transition = "opacity .3s";
    t.style.opacity    = "0";
    setTimeout(() => t.remove(), 300);
  }, 4000);
}

/* Toast keyframe */
const s = document.createElement("style");
s.textContent = `
  @keyframes fadeInUp {
    from { transform:translateY(16px); opacity:0 }
    to   { transform:translateY(0);    opacity:1 }
  }`;
document.head.appendChild(s);
