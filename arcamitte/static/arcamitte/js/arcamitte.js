/**
 * ARCAMITTE - Motor Interactivo Accesible (Native Dialogs, Tom Select, HTMX)
 */

function arcaAnnounce(message) {
  const region = document.getElementById("arcaLiveRegion");
  if (!region || !message) return;
  region.textContent = "";
  requestAnimationFrame(function () {
    region.textContent = message;
  });
}

/**
 * Controlador de Modales (compatibilidad + foco), <dialog> nativos, Dropdowns y Alertas
 */
(function initArcamitteDialog() {
  const FOCUSABLE_SELECTOR =
    'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

  class ArcaModal {
    constructor(el) {
      this.el = el;
      this.previousFocus = null;
    }
    show() {
      if (!this.el) return;
      this.previousFocus = document.activeElement;
      this.el.classList.add("show");
      this.el.style.display = "flex";
      this.el.removeAttribute("aria-hidden");
      this.el.setAttribute("aria-modal", "true");
      this.el.setAttribute("role", "dialog");
      const firstFocusable =
        this.el.querySelector("[autofocus]") ||
        this.el.querySelector(FOCUSABLE_SELECTOR);
      if (firstFocusable) firstFocusable.focus();
      this.el.dispatchEvent(new CustomEvent("shown.arca.modal", { bubbles: true }));
    }
    hide() {
      if (!this.el) return;
      this.el.classList.remove("show");
      this.el.style.display = "none";
      this.el.setAttribute("aria-hidden", "true");
      this.el.removeAttribute("aria-modal");
      document.querySelectorAll(".modal-backdrop").forEach(function (bd) {
        bd.remove();
      });
      if (this.previousFocus && typeof this.previousFocus.focus === "function") {
        this.previousFocus.focus();
      }
      this.el.dispatchEvent(new CustomEvent("hidden.arca.modal", { bubbles: true }));
    }
    static getOrCreateInstance(el) {
      if (!el) return new ArcaModal(null);
      if (!el._arcaModalInstance) {
        el._arcaModalInstance = new ArcaModal(el);
      }
      return el._arcaModalInstance;
    }
    static getInstance(el) {
      return el ? el._arcaModalInstance || new ArcaModal(el) : null;
    }
  }

  window.ArcaModal = ArcaModal;
  window.Arcamitte = Object.assign(window.Arcamitte || {}, { Modal: ArcaModal });

  function closeAllDropdowns() {
    document.querySelectorAll(".dropdown-menu.show").forEach(function (menu) {
      menu.classList.remove("show");
      const btnId = menu.getAttribute("aria-labelledby");
      const trigger = btnId ? document.getElementById(btnId) : null;
      if (trigger) trigger.setAttribute("aria-expanded", "false");
    });
  }

  function openConfirmDialog(trigger) {
    const dialog = document.getElementById("arcaConfirmDialog");
    if (!dialog || typeof dialog.showModal !== "function") return false;

    const form = document.getElementById("arcaConfirmForm");
    const nextInput = document.getElementById("arcaConfirmNext");
    const header = document.getElementById("arcaConfirmHeader");
    const title = document.getElementById("arcaConfirmTitle");
    const body = document.getElementById("arcaConfirmBody");
    const subtext = document.getElementById("arcaConfirmSubtext");
    const reasonWrap = document.getElementById("arcaConfirmReasonWrap");
    const reasonLabel = document.getElementById("arcaConfirmReasonLabel");
    const reasonField = document.getElementById("arcaConfirmReason");
    const submitBtn = document.getElementById("arcaConfirmSubmit");

    form.action = trigger.dataset.confirmAction || "";
    if (nextInput) nextInput.value = trigger.dataset.confirmNext || "";
    title.textContent = trigger.dataset.confirmTitle || "";
    body.textContent = trigger.dataset.confirmBody || "";

    if (subtext) {
      const sub = trigger.dataset.confirmSubtext || "";
      subtext.textContent = sub;
      subtext.hidden = !sub;
    }

    const reasonMode = trigger.dataset.confirmReason || "";
    if (reasonWrap && reasonField) {
      const showReason = reasonMode === "required" || reasonMode === "optional";
      reasonWrap.hidden = !showReason;
      reasonField.required = reasonMode === "required";
      reasonField.value = "";
      if (reasonLabel && trigger.dataset.confirmReasonLabel) {
        reasonLabel.textContent = trigger.dataset.confirmReasonLabel;
      }
    }

    const isPrimary = trigger.dataset.confirmVariant === "primary";
    if (header) {
      header.classList.toggle("bg-danger", !isPrimary);
      header.classList.toggle("bg-primary", isPrimary);
    }
    if (submitBtn) {
      submitBtn.classList.toggle("btn-danger", !isPrimary);
      submitBtn.classList.toggle("btn-primary", isPrimary);
      submitBtn.textContent = trigger.dataset.confirmSubmit || "Confirmar";
    }

    dialog.showModal();
    return true;
  }

  document.addEventListener("click", function (e) {
    // 0. Diálogo nativo de confirmación destructiva
    const confirmTrigger = e.target.closest("[data-confirm-action]");
    if (confirmTrigger) {
      e.preventDefault();
      openConfirmDialog(confirmTrigger);
      return;
    }

    // Cerrar <dialog> nativo
    const dialogClose = e.target.closest("[data-dialog-close]");
    if (dialogClose) {
      e.preventDefault();
      const dlg = dialogClose.closest("dialog");
      if (dlg && dlg.open) dlg.close("cancel");
      return;
    }

    // Botones mostrar/ocultar contraseña accesibles
    const pwdToggle = e.target.closest("[data-toggle-pwd]");
    if (pwdToggle) {
      e.preventDefault();
      const targetId = pwdToggle.getAttribute("data-toggle-pwd");
      const input = targetId ? document.getElementById(targetId) : null;
      if (!input) return;
      const showing = input.type === "password";
      input.type = showing ? "text" : "password";
      pwdToggle.setAttribute("aria-pressed", showing ? "true" : "false");
      const iconEl = pwdToggle.querySelector("svg, i");
      if (iconEl && window.feather) {
        const replacement = document.createElement("i");
        replacement.setAttribute("data-feather", showing ? "eye-off" : "eye");
        replacement.setAttribute("aria-hidden", "true");
        replacement.style.width = "15px";
        replacement.style.height = "15px";
        iconEl.replaceWith(replacement);
        window.feather.replace({ "aria-hidden": "true" });
      }
      return;
    }

    // Botones de copia declarativos [data-copy-target]
    const copyBtn = e.target.closest("[data-copy-target]");
    if (copyBtn) {
      e.preventDefault();
      window.arcaCopyToClipboard(
        copyBtn.getAttribute("data-copy-target"),
        copyBtn.getAttribute("data-copy-status")
      );
      return;
    }

    // 1. Abrir Modal: [data-arca-toggle="modal"]
    const modalTrigger = e.target.closest("[data-arca-toggle='modal'], [data-modal-target]");
    if (modalTrigger) {
      e.preventDefault();
      const targetSel =
        modalTrigger.getAttribute("data-arca-target") ||
        modalTrigger.getAttribute("data-modal-target") ||
        modalTrigger.getAttribute("href");
      if (targetSel) {
        const modalEl = targetSel.startsWith("#")
          ? document.querySelector(targetSel)
          : document.getElementById(targetSel);
        if (modalEl) ArcaModal.getOrCreateInstance(modalEl).show();
      }
      return;
    }

    // 2. Cerrar Modal: [data-arca-dismiss="modal"] o clic en backdrop
    const modalDismiss = e.target.closest("[data-arca-dismiss='modal'], [data-modal-hide]");
    if (modalDismiss) {
      e.preventDefault();
      const modalTargetId = modalDismiss.getAttribute("data-modal-hide");
      const modalEl = modalTargetId
        ? document.getElementById(modalTargetId)
        : modalDismiss.closest(".modal");
      if (modalEl) ArcaModal.getOrCreateInstance(modalEl).hide();
      return;
    }
    if (
      e.target.classList &&
      e.target.classList.contains("modal") &&
      e.target.classList.contains("show")
    ) {
      ArcaModal.getOrCreateInstance(e.target).hide();
      return;
    }

    // 3. Cerrar Alerta: [data-arca-dismiss="alert"]
    const alertDismiss = e.target.closest("[data-arca-dismiss='alert'], [data-dismiss-target]");
    if (alertDismiss) {
      e.preventDefault();
      const alertTargetId = alertDismiss.getAttribute("data-dismiss-target");
      const alertEl = alertTargetId
        ? document.querySelector(alertTargetId)
        : alertDismiss.closest(".alert");
      if (alertEl) alertEl.remove();
      return;
    }

    // 4. Toggle Dropdown: [data-arca-toggle="dropdown"]
    const dropdownTrigger = e.target.closest("[data-arca-toggle='dropdown'], [data-dropdown-toggle]");
    if (dropdownTrigger) {
      e.preventDefault();
      e.stopPropagation();
      const dropdownTargetId = dropdownTrigger.getAttribute("data-dropdown-toggle");
      const parent = dropdownTrigger.closest(".dropdown") || dropdownTrigger.parentElement;
      const menu = dropdownTargetId
        ? document.getElementById(dropdownTargetId)
        : parent
          ? parent.querySelector(".dropdown-menu")
          : null;
      const wasOpen = Boolean(menu && menu.classList.contains("show"));
      closeAllDropdowns();
      if (menu && !wasOpen) {
        menu.classList.add("show");
        dropdownTrigger.setAttribute("aria-expanded", "true");
      }
      return;
    }

    if (!e.target.closest(".dropdown-menu")) {
      closeAllDropdowns();
    }

    // 5. Toggle Collapse: [data-arca-toggle="collapse"]
    const collapseTrigger = e.target.closest("[data-arca-toggle='collapse']");
    if (collapseTrigger) {
      e.preventDefault();
      const targetSel =
        collapseTrigger.getAttribute("data-arca-target") ||
        collapseTrigger.getAttribute("href");
      if (targetSel) {
        const targetEl = document.querySelector(targetSel);
        if (targetEl) {
          const isHidden = targetEl.classList.toggle("d-none");
          targetEl.classList.toggle("show");
          collapseTrigger.setAttribute("aria-expanded", isHidden ? "false" : "true");
        }
      }
    }
  });

  // Teclado: Escape y trampa de foco para modales legacy .modal.show
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") {
      document.querySelectorAll(".modal.show").forEach(function (m) {
        ArcaModal.getOrCreateInstance(m).hide();
      });
      closeAllDropdowns();
      return;
    }

    if (e.key === "Tab") {
      const openModal = document.querySelector(".modal.show");
      if (!openModal) return;
      const focusables = Array.from(openModal.querySelectorAll(FOCUSABLE_SELECTOR));
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  });
})();

/**
 * Sincroniza visualmente todos los comboboxes arca-searchable-select con el valor actual de su <select>.
 */
window.arcaSyncSearchableSelects = function () {
  document.querySelectorAll("select.arca-searchable-select").forEach(function (select) {
    if (select.tomselect) {
      const defaultVal = select.options.length > 0 ? select.options[0].value : "";
      select.tomselect.setValue(select.value || defaultVal, true);
    }
  });
};

function arcaFormatSelectEntry(select, data, escape, isItem) {
  const val = (data.value || "").toString();
  const rawText = (data.text || "").toString().trim();

  if (!val || (val === "all" && rawText.startsWith("--"))) {
    const cleanDefault = rawText.replace(/^--\s*/, "").replace(/\s*--$/, "");
    return '<span class="text-muted">' + escape(cleanDefault) + "</span>";
  }

  if (val === "NONE") {
    return (
      '<span class="d-inline-flex align-items-center gap-2">' +
      '<span class="arca-ts-badge arca-ts-badge-personal">PERSONAL</span>' +
      "<span>" +
      escape(rawText) +
      "</span>" +
      "</span>"
    );
  }

  const uoDashMatch = rawText.match(/^([A-Z0-9_-]{2,16})\s+-\s+(.+)$/);
  if (uoDashMatch) {
    return (
      '<span class="d-inline-flex align-items-center gap-2 text-truncate">' +
      '<span class="arca-ts-badge">' +
      escape(uoDashMatch[1]) +
      "</span>" +
      '<span class="text-truncate">' +
      escape(uoDashMatch[2]) +
      "</span>" +
      "</span>"
    );
  }

  if (select && select.id === "userFilterSelect") {
    const userMatch = rawText.match(/^([^\s(]+)(?:\s*\((.+)\))?$/);
    if (userMatch) {
      const uname = userMatch[1];
      const fullName = userMatch[2] || "";
      const initial = uname.charAt(0).toUpperCase();
      return (
        '<span class="d-inline-flex align-items-center gap-2 text-truncate">' +
        '<span class="arca-ts-avatar">' +
        escape(initial) +
        "</span>" +
        '<span class="fw-semibold">' +
        escape(uname) +
        "</span>" +
        (fullName && !isItem
          ? '<span class="text-muted small text-truncate">(' + escape(fullName) + ")</span>"
          : "") +
        "</span>"
      );
    }
  }

  return "<span>" + escape(rawText) + "</span>";
}

function arcaInitSearchableSelects() {
  if (typeof TomSelect === "undefined") return;
  document.querySelectorAll("select.arca-searchable-select").forEach(function (select) {
    if (select.dataset.boundSearchableSelect === "1") return;
    select.dataset.boundSearchableSelect = "1";

    const allowCustom = select.dataset.allowCustom === "1";
    const defaultOpt = select.options.length > 0 ? select.options[0] : null;
    const defaultVal = defaultOpt ? defaultOpt.value : "";
    const defaultLabel = defaultOpt
      ? defaultOpt.textContent.trim().replace(/^--\s*/, "").replace(/\s*--$/, "")
      : "";
    const placeholderText = select.getAttribute("data-placeholder") || defaultLabel;

    const ts = new TomSelect(select, {
      create: allowCustom
        ? function (input) {
            return { value: input.trim(), text: input.trim() };
          }
        : false,
      createOnBlur: allowCustom,
      persist: false,
      allowEmptyOption: true,
      maxOptions: 250,
      placeholder: placeholderText,
      plugins: ["clear_button"],
      render: {
        option: function (data, escape) {
          return '<div class="option">' + arcaFormatSelectEntry(select, data, escape, false) + "</div>";
        },
        item: function (data, escape) {
          return '<div class="item">' + arcaFormatSelectEntry(select, data, escape, true) + "</div>";
        },
        option_create: function (data, escape) {
          return '<div class="create">Filtrar por: <strong>"' + escape(data.input) + '"</strong></div>';
        },
        no_results: function (data, escape) {
          return '<div class="no-results">Sin coincidencias para "' + escape(data.input) + '"</div>';
        },
      },
      onChange: function (val) {
        if (val === "" && defaultVal !== "" && select.value !== defaultVal) {
          ts.setValue(defaultVal, true);
          select.value = defaultVal;
        }
        select.dispatchEvent(new Event("change", { bubbles: true }));
      },
    });
  });
}

function arcaBindLoadingForms() {
  document.querySelectorAll("form[data-loading-form]").forEach(function (form) {
    if (form.dataset.boundLoadingForm === "1") return;
    form.dataset.boundLoadingForm = "1";

    form.addEventListener("submit", function () {
      if (!form.checkValidity()) return;
      const submitBtn = form.querySelector('button[type="submit"]');
      if (!submitBtn || submitBtn.disabled) return;
      submitBtn.disabled = true;
      submitBtn.setAttribute("aria-busy", "true");
      const loadingText = submitBtn.getAttribute("data-loading-label");
      if (loadingText) {
        submitBtn.textContent = "";
        const spinner = document.createElement("progress");
        spinner.className = "loading-spinner";
        spinner.setAttribute("aria-hidden", "true");
        const span = document.createElement("span");
        span.textContent = loadingText;
        submitBtn.appendChild(spinner);
        submitBtn.appendChild(span);
      }
    });
  });
}

function arcaInitInteractiveComponents() {
  if (typeof feather !== "undefined") {
    feather.replace({ "aria-hidden": "true" });
  }

  arcaInitSearchableSelects();
  arcaBindLoadingForms();

  // Formularios modales que disparan descargas forenses / certificadas
  document.querySelectorAll("form[data-download-modal-form]").forEach(function (form) {
    if (form.dataset.boundDownloadModal === "1") return;
    form.dataset.boundDownloadModal = "1";

    form.addEventListener("submit", function (e) {
      e.preventDefault();
      const modalEl = form.closest(".modal");
      const formData = new FormData(form);
      const actionUrl = form.getAttribute("action") || window.location.href;
      const submitBtn = form.querySelector('button[type="submit"]');
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.setAttribute("aria-busy", "true");
      }

      fetch(actionUrl, {
        method: "POST",
        body: formData,
        credentials: "same-origin",
      })
        .then(function (response) {
          const disp = response.headers.get("Content-Disposition") || "";
          if (response.ok && disp.toLowerCase().includes("attachment")) {
            let filename = "arcamitte_certificado.bin";
            const match = disp.match(/filename="?([^";]+)"?/i);
            if (match && match[1]) filename = match[1];
            return response.blob().then(function (blob) {
              if (modalEl && window.ArcaModal) {
                window.ArcaModal.getOrCreateInstance(modalEl).hide();
              }
              const blobUrl = URL.createObjectURL(blob);
              const a = document.createElement("a");
              a.href = blobUrl;
              a.download = filename;
              document.body.appendChild(a);
              a.click();
              document.body.removeChild(a);
              setTimeout(function () {
                URL.revokeObjectURL(blobUrl);
              }, 2000);
              form.reset();
              setTimeout(function () {
                window.location.reload();
              }, 350);
            });
          }
          window.location.reload();
        })
        .catch(function () {
          if (submitBtn) {
            submitBtn.disabled = false;
            submitBtn.removeAttribute("aria-busy");
          }
          arcaAnnounce("No se pudo completar la descarga. Inténtelo de nuevo.");
        });
    });
  });

  // Enlaces de descarga reactiva
  document.querySelectorAll("a[data-reactive-download]").forEach(function (link) {
    if (link.dataset.boundReactiveDownload === "1") return;
    link.dataset.boundReactiveDownload = "1";
    link.addEventListener("click", function () {
      setTimeout(function () {
        window.location.reload();
      }, 900);
    });
  });

  // Filtro instantáneo reactivo en tablas locales (Usuarios / UOs)
  document.querySelectorAll("input[data-reactive-table-filter]").forEach(function (input) {
    if (input.dataset.boundTableFilter === "1") return;
    input.dataset.boundTableFilter = "1";

    const targetSelector = input.getAttribute("data-reactive-table-filter");
    input.addEventListener("input", function () {
      const term = (input.value || "").trim().toLowerCase();
      const tbody = document.querySelector(targetSelector);
      if (!tbody) return;
      let visibleCount = 0;
      tbody.querySelectorAll("tr").forEach(function (row) {
        if (row.querySelector("td[colspan]")) return;
        const text = (row.textContent || "").toLowerCase();
        const match = !term || text.includes(term);
        row.style.display = match ? "" : "none";
        if (match) visibleCount++;
      });
      arcaAnnounce(visibleCount + " resultados mostrados.");
    });
  });
}

document.addEventListener("DOMContentLoaded", function () {
  arcaInitInteractiveComponents();

  const toggleBtn = document.getElementById("arcaSidebarToggle");
  const sidebar = document.getElementById("arcaSidebar");
  const overlay = document.getElementById("arcaSidebarOverlay");
  const mainShell = document.getElementById("arcaMainShell");

  function setMobileSidebarState(open) {
    if (!sidebar) return;
    sidebar.classList.toggle("show", open);
    if (overlay) overlay.classList.toggle("show", open);
    if (toggleBtn) toggleBtn.setAttribute("aria-expanded", open ? "true" : "false");
    if (mainShell && window.innerWidth < 992) {
      mainShell.inert = open;
    }
    if (!open && toggleBtn && window.innerWidth < 992) {
      toggleBtn.focus();
    }
  }

  if (toggleBtn && sidebar) {
    toggleBtn.addEventListener("click", function (e) {
      e.preventDefault();
      if (window.innerWidth < 992) {
        setMobileSidebarState(!sidebar.classList.contains("show"));
      } else {
        const collapsed = sidebar.classList.toggle("collapsed");
        toggleBtn.setAttribute("aria-expanded", collapsed ? "false" : "true");
      }
    });
  }

  if (overlay) {
    overlay.addEventListener("click", function () {
      setMobileSidebarState(false);
    });
  }

  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && sidebar && sidebar.classList.contains("show") && window.innerWidth < 992) {
      setMobileSidebarState(false);
    }
  });
});

document.addEventListener("htmx:afterSwap", function (evt) {
  arcaInitInteractiveComponents();
  const target = evt.detail && evt.detail.target;
  if (target) {
    const rows = target.querySelectorAll("tbody tr:not(:has(td[colspan]))").length;
    arcaAnnounce("Listado actualizado: " + rows + " elementos.");
  }
});

document.addEventListener("htmx:afterSettle", function () {
  arcaInitInteractiveComponents();
});

// Copiado al portapapeles accesible (live region controlada por opacity + VoiceOver dedup)
const arcaCopyTimers = new WeakMap();
let arcaLastCopyMsg = "";

window.arcaCopyToClipboard = function (targetId, feedbackId) {
  const target = document.getElementById(targetId);
  if (!target) return;
  const text = target.matches("input, textarea")
    ? target.value
    : (target.innerText || target.textContent || "").trim();
  if (!text) return;

  const feedback = feedbackId ? document.getElementById(feedbackId) : null;

  function showStatus(ok) {
    let msg = ok ? "✓ Copiado al portapapeles" : "No se pudo copiar";
    if (msg === arcaLastCopyMsg) msg += "\u00A0";
    arcaLastCopyMsg = msg;

    if (feedback) {
      clearTimeout(arcaCopyTimers.get(feedback));
      feedback.classList.toggle("text-success", ok);
      feedback.classList.toggle("text-danger", !ok);
      feedback.textContent = "";
      feedback.classList.add("is-visible");
      requestAnimationFrame(function () {
        feedback.textContent = msg;
      });
      arcaCopyTimers.set(
        feedback,
        setTimeout(function () {
          feedback.classList.remove("is-visible");
          feedback.textContent = "";
        }, 2500)
      );
    } else {
      arcaAnnounce(msg);
    }
  }

  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    navigator.clipboard.writeText(text).then(
      function () {
        showStatus(true);
      },
      function () {
        showStatus(false);
      }
    );
  } else {
    showStatus(false);
  }
};

// Delegación segura CSP-compatible para formularios con confirmación (sin onsubmit inline)
document.addEventListener("submit", function (evt) {
  const form = evt.target;
  if (!form || !form.matches || !form.matches("form[data-confirm-form]")) return;
  const msg = form.getAttribute("data-confirm-form") || "";
  if (msg && !window.confirm(msg)) {
    evt.preventDefault();
  }
});

// Selector de Tema Corporativo (Claro / Oscuro cálido) con persistencia en localStorage
(function initArcamitteThemeSwitcher() {
  const STORAGE_KEY = "arca_theme";

  function getActiveTheme() {
    try {
      return localStorage.getItem(STORAGE_KEY) === "dark" ? "dark" : "light";
    } catch (e) {
      return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
    }
  }

  function applyTheme(theme, persist) {
    const normalized = theme === "dark" ? "dark" : "light";
    if (normalized === "dark") {
      document.documentElement.setAttribute("data-theme", "dark");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }

    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) {
      meta.setAttribute("content", normalized);
    }

    if (persist) {
      try {
        localStorage.setItem(STORAGE_KEY, normalized);
      } catch (e) {}
    }

    document.querySelectorAll("[data-arca-theme]").forEach(function (btn) {
      const isCurrent = btn.getAttribute("data-arca-theme") === normalized;
      btn.classList.toggle("active-operational", isCurrent);
      btn.setAttribute("aria-pressed", isCurrent ? "true" : "false");
    });

    document.dispatchEvent(new CustomEvent("arca:themechange", { detail: { theme: normalized } }));
  }

  document.addEventListener("DOMContentLoaded", function () {
    applyTheme(getActiveTheme(), false);
  });

  document.addEventListener("click", function (evt) {
    const btn = evt.target.closest("[data-arca-theme]");
    if (!btn) return;
    evt.preventDefault();
    const targetTheme = btn.getAttribute("data-arca-theme");
    applyTheme(targetTheme, true);
  });

  // Selector desplegable escalable de idiomas (<select data-arca-lang-select="1">)
  document.addEventListener("change", function (evt) {
    const sel = evt.target && evt.target.closest ? evt.target.closest("[data-arca-lang-select]") : null;
    if (!sel || !sel.value) return;
    const baseUrl = sel.getAttribute("data-lang-url");
    const nextPath = sel.getAttribute("data-lang-next") || window.location.pathname + window.location.search;
    if (baseUrl) {
      window.location.assign(
        baseUrl + "?lang=" + encodeURIComponent(sel.value) + "&next=" + encodeURIComponent(nextPath)
      );
    }
  });
})();
