(function () {
  const saved = localStorage.getItem("ale_theme");
  const isDark = saved ? saved === "dark" : true;
  document.documentElement.classList.toggle("dark", isDark);

  window.toggleTheme = function () {
    const nowDark = !document.documentElement.classList.contains("dark");
    document.documentElement.classList.toggle("dark", nowDark);
    localStorage.setItem("ale_theme", nowDark ? "dark" : "light");
  };

  window.copyText = function (id, btn) {
    const el = document.getElementById(id);
    if (!el) return;
    const text = el.innerText.trim();
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => flashBtn(btn));
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      flashBtn(btn);
    }
  };

  function flashBtn(btn) {
    if (!btn) return;
    const orig = btn.innerText;
    btn.innerText = "Tersalin!";
    setTimeout(() => { btn.innerText = orig; }, 1400);
  }

  window.onPresetChange = function (selectEl) {
    const form = selectEl.closest("form") || document;
    let box = form.querySelector(".custom-port-fields");
    if (!box) box = document.getElementById("custom-port-fields");
    if (!box) return;
    const isCustom = selectEl.value === "custom";
    box.style.display = isCustom ? "block" : "none";
    const portInput = box.querySelector('input[name="custom_target_port"]');
    if (portInput) {
      portInput.required = isCustom;
      if (!isCustom) portInput.value = "";
    }
  };

  function initPresetFields() {
    const sels = document.querySelectorAll('select[name="service_preset"]');
    sels.forEach(function (sel) { window.onPresetChange(sel); });
  }

  window.onPaymentMethodChange = function (selectEl) {
    const value = selectEl.value;
    document.querySelectorAll('[data-pay-method]').forEach(function (el) {
      el.style.display = (el.getAttribute('data-pay-method') === value) ? 'block' : 'none';
    });
  };

  function initPaymentMethodFields() {
    const sel = document.querySelector('select[name="payment_method"]');
    if (sel) window.onPaymentMethodChange(sel);
  }

  // Notifikasi sementara: semua .alert hilang setelah 3 detik.
  function autoHideAlerts() {
    const alerts = document.querySelectorAll(".alert");
    for (let i = 0; i < alerts.length; i++) {
      setTimeout(() => alerts[i].remove(), 3000);
    }
  }

  window.togglePassword = function(inputId, btn) {
    const input = document.getElementById(inputId);
    if (!input) return;
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    if (btn) {
      btn.style.color = show ? 'var(--primary)' : 'var(--muted)';
      btn.setAttribute('aria-label', show ? 'Sembunyikan password' : 'Tampilkan password');
    }
  };

  function initReveal() {
    const els = document.querySelectorAll('.reveal');
    if (!els.length) return;
    if (!('IntersectionObserver' in window)) {
      els.forEach(function(el){ el.classList.add('visible'); });
      return;
    }
    const obs = new IntersectionObserver(function(entries){
      entries.forEach(function(entry){
        if (entry.isIntersecting) {
          entry.target.classList.add('visible');
          obs.unobserve(entry.target);
        }
      });
    }, { threshold: 0.12 });
    els.forEach(function(el){ obs.observe(el); });
  }

  function initBottomNavActive() {
    const path = window.location.pathname || "/";
    const items = document.querySelectorAll(".bottombar-item[href]");
    let best = null;
    let bestLen = -1;
    items.forEach(function (a) {
      const href = a.getAttribute("href");
      if (!href) return;
      const isExact = path === href;
      const isPrefix = href !== "/" && path.indexOf(href + "/") === 0;
      if (isExact || isPrefix) {
        if (href.length > bestLen) { best = a; bestLen = href.length; }
      }
    });
    // special case: /orders should win over /order
    if (best) best.classList.add("active");
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function(){ autoHideAlerts(); initPresetFields(); initPaymentMethodFields(); initBottomNavActive(); initReveal(); });
  } else {
    autoHideAlerts();
    initPresetFields();
    initPaymentMethodFields();
    initBottomNavActive();
    initReveal();
  }
})();
