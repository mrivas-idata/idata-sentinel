/* IDATA Sentinel — comportamiento de la interfaz.
   Mejora progresiva: sin este archivo todo sigue siendo legible y usable
   (acordeones <details>, menús <details>, formularios que envían igual,
   página de progreso con recarga automática en <noscript>). */
(function () {
  "use strict";

  var THEME_KEY = "sentinel-theme";
  var root = document.documentElement;
  var media = window.matchMedia ? window.matchMedia("(prefers-color-scheme: light)") : null;
  var $ = function (sel, ctx) { return (ctx || document).querySelector(sel); };
  var $$ = function (sel, ctx) { return Array.prototype.slice.call((ctx || document).querySelectorAll(sel)); };

  /* ---------- notificación breve ---------- */
  var toastTimer;
  function toast(msg) {
    var el = $("[data-toast]");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("is-visible");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.classList.remove("is-visible"); }, 2200);
  }

  /* ---------- apariencia ---------- */
  function resolveTheme(pref) {
    if (pref === "system") return media && media.matches ? "light" : "dark";
    return pref === "light" ? "light" : "dark";
  }
  function applyTheme(pref) {
    root.setAttribute("data-theme", resolveTheme(pref));
    root.setAttribute("data-theme-pref", pref);
    $$("[data-theme-input]").forEach(function (i) { i.checked = i.value === pref; });
  }
  function initTheme() {
    applyTheme(root.getAttribute("data-theme-pref") || "dark");
    $$("[data-theme-input]").forEach(function (input) {
      input.addEventListener("change", function () {
        if (!input.checked) return;
        try { localStorage.setItem(THEME_KEY, input.value); } catch (e) { /* almacenamiento no disponible */ }
        root.classList.add("theme-switching");
        applyTheme(input.value);
        setTimeout(function () { root.classList.remove("theme-switching"); }, 400);
      });
    });
    if (media) {
      var onChange = function () { if (root.getAttribute("data-theme-pref") === "system") applyTheme("system"); };
      if (media.addEventListener) media.addEventListener("change", onChange);
      else if (media.addListener) media.addListener(onChange);
    }
  }

  /* ---------- menús desplegables y panel móvil ---------- */
  function initMenus() {
    var menus = $$("details.menu");
    document.addEventListener("click", function (e) {
      menus.forEach(function (m) { if (m.open && !m.contains(e.target)) m.open = false; });
    });
    document.addEventListener("keydown", function (e) {
      if (e.key !== "Escape") return;
      menus.forEach(function (m) {
        if (m.open) { m.open = false; var s = m.querySelector("summary"); if (s) s.focus(); }
      });
    });
    menus.forEach(function (m) {
      m.addEventListener("toggle", function () {
        if (m.open) menus.forEach(function (o) { if (o !== m) o.open = false; });
      });
    });

    /* Panel lateral: contraer / expandir (escritorio), recordado entre páginas */
    var collapse = $("[data-sidebar-toggle]");
    if (collapse) {
      var syncCollapse = function () {
        var c = root.classList.contains("sb-collapsed");
        collapse.setAttribute("aria-expanded", c ? "false" : "true");
        collapse.setAttribute("aria-label", c ? "Expandir panel lateral" : "Contraer panel lateral");
        collapse.setAttribute("data-tip", c ? "Expandir panel" : "Contraer panel");
        var label = collapse.querySelector(".side-text");
        if (label) label.textContent = c ? "Expandir panel" : "Contraer panel";
      };
      syncCollapse();
      collapse.addEventListener("click", function () {
        var c = root.classList.toggle("sb-collapsed");
        try { localStorage.setItem("sentinel-sidebar", c ? "collapsed" : "expanded"); } catch (e) { /* sin almacenamiento */ }
        syncCollapse();
      });
    }

    var toggle = $("[data-nav-toggle]");
    if (!toggle) return;
    function setOpen(open) {
      document.body.classList.toggle("nav-open", open);
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      if (open) { var first = $("#menu-lateral a, #menu-lateral button"); if (first) first.focus(); }
    }
    toggle.addEventListener("click", function () { setOpen(!document.body.classList.contains("nav-open")); });
    $$("[data-nav-close]").forEach(function (b) { b.addEventListener("click", function () { setOpen(false); toggle.focus(); }); });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && document.body.classList.contains("nav-open")) { setOpen(false); toggle.focus(); }
    });
  }

  /* ---------- hallazgos: filtros + panel de detalle ---------- */
  function initFindings() {
    var list = $("[data-findings]");
    if (!list) return;
    var items = $$(".finding", list);
    var buttons = $$("[data-filter-sev]");
    var search = $("[data-filter-text]");
    var category = $("[data-filter-cat]");
    var aspect = $("[data-filter-aspect]");
    var empty = $("[data-findings-empty]");
    var counter = $("[data-findings-visible]");
    var pane = $("[data-detail-pane]");
    var wide = window.matchMedia ? window.matchMedia("(min-width: 1180px)") : { matches: false };
    var state = { sev: "all", text: "", cat: "", aspect: "" };
    var selected = null;

    function select(el, focusPane) {
      if (!pane || !el) return;
      if (selected) selected.classList.remove("is-selected");
      selected = el;
      el.classList.add("is-selected");
      var body = el.querySelector(".finding-body");
      pane.innerHTML = body ? body.innerHTML : "";
      bindCopy(pane);
      pane.scrollTop = 0;
      if (focusPane) pane.focus({ preventScroll: true });
    }

    function firstVisible() {
      for (var i = 0; i < items.length; i++) if (!items[i].hidden) return items[i];
      return null;
    }

    function apply() {
      var visible = 0;
      items.forEach(function (el) {
        var ok = (state.sev === "all" || el.getAttribute("data-sev") === state.sev) &&
                 (!state.cat || el.getAttribute("data-cat") === state.cat) &&
                 (!state.aspect || el.getAttribute("data-aspect") === state.aspect) &&
                 (!state.text || (el.getAttribute("data-search") || "").indexOf(state.text) !== -1);
        el.hidden = !ok;
        if (ok) visible += Number(el.getAttribute("data-count") || 1);
      });
      if (empty) empty.classList.toggle("is-visible", visible === 0);
      if (counter) counter.textContent = String(visible);
      if (wide.matches && (!selected || selected.hidden)) {
        var f = firstVisible();
        if (f) select(f, false); else if (pane) pane.innerHTML = "";
      }
    }

    function setSev(sev) {
      state.sev = sev;
      buttons.forEach(function (b) { b.setAttribute("aria-pressed", b.getAttribute("data-filter-sev") === sev ? "true" : "false"); });
      apply();
    }

    function resetFilters() {
      state = { sev: "all", text: "", cat: "", aspect: "" };
      if (search) search.value = "";
      if (category) category.value = "";
      if (aspect) aspect.value = "";
      setSev("all");
    }

    buttons.forEach(function (btn) { btn.addEventListener("click", function () { setSev(btn.getAttribute("data-filter-sev")); }); });
    if (search) search.addEventListener("input", function () { state.text = search.value.trim().toLowerCase(); apply(); });
    if (category) category.addEventListener("change", function () { state.cat = category.value; apply(); });
    if (aspect) aspect.addEventListener("change", function () { state.aspect = aspect.value; apply(); });
    $$("[data-filter-reset]").forEach(function (b) { b.addEventListener("click", resetFilters); });

    // Indicadores del resumen: llevan a la lista ya filtrada.
    $$("[data-filter-link]").forEach(function (a) {
      a.addEventListener("click", function () { resetFilters(); setSev(a.getAttribute("data-filter-link")); });
    });

    // En escritorio la fila selecciona; en móvil se despliega como acordeón.
    items.forEach(function (el) {
      el.querySelector("summary").addEventListener("click", function (e) {
        if (!wide.matches) return;
        e.preventDefault();
        select(el, true);
      });
    });

    function openFinding(id, scroll) {
      var target = document.getElementById(id);
      if (!target || items.indexOf(target) === -1) return;
      if (target.hidden) resetFilters();
      if (wide.matches) select(target, false); else target.open = true;
      if (scroll !== false) target.scrollIntoView({ block: "center" });
      var s = target.querySelector("summary"); if (s) s.focus({ preventScroll: true });
    }
    $$("[data-open-finding]").forEach(function (a) {
      a.addEventListener("click", function (e) { e.preventDefault(); openFinding(a.getAttribute("data-open-finding")); history.replaceState(null, "", "#" + a.getAttribute("data-open-finding")); });
    });
    window.addEventListener("hashchange", function () { if (location.hash) openFinding(location.hash.slice(1)); });

    function onResize() {
      if (wide.matches) { if (!selected || selected.hidden) { var f = firstVisible(); if (f) select(f, false); } }
    }
    if (wide.addEventListener) wide.addEventListener("change", onResize);
    onResize();
    if (location.hash) openFinding(location.hash.slice(1));
  }

  /* ---------- copiar al portapapeles ---------- */
  function bindCopy(ctx) {
    $$("[data-copy]", ctx).forEach(function (b) {
      if (b._bound) return; b._bound = true;
      b.addEventListener("click", function (e) {
        e.preventDefault(); e.stopPropagation();
        var text = b.getAttribute("data-copy");
        var done = function () { toast("Identificador copiado"); };
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, function () { toast("No se pudo copiar"); });
        else toast("Copia no disponible en este navegador");
      });
    });
  }

  /* ---------- pestañas accesibles ---------- */
  function initTabs() {
    $$("[data-tabs]").forEach(function (box) {
      var tabs = $$('[role="tab"]', box);
      if (!tabs.length) return;
      function activate(tab, focus) {
        tabs.forEach(function (t) {
          var on = t === tab;
          t.setAttribute("aria-selected", on ? "true" : "false");
          t.tabIndex = on ? 0 : -1;
          var panel = document.getElementById(t.getAttribute("aria-controls"));
          if (panel) panel.hidden = !on;
        });
        if (focus) tab.focus();
      }
      tabs.forEach(function (t, i) {
        t.addEventListener("click", function () { activate(t, false); });
        t.addEventListener("keydown", function (e) {
          var n = null;
          if (e.key === "ArrowRight") n = tabs[(i + 1) % tabs.length];
          if (e.key === "ArrowLeft") n = tabs[(i - 1 + tabs.length) % tabs.length];
          if (e.key === "Home") n = tabs[0];
          if (e.key === "End") n = tabs[tabs.length - 1];
          if (n) { e.preventDefault(); activate(n, true); }
        });
      });
      // Si la dirección trae un ancla (#niveles, #costos…), abre la pestaña que la contiene.
      var start = tabs[0];
      var target = null;
      try { target = location.hash ? document.getElementById(decodeURIComponent(location.hash.slice(1))) : null; } catch (e) { target = null; }
      if (target) {
        tabs.forEach(function (t) {
          var panel = document.getElementById(t.getAttribute("aria-controls"));
          if (panel && (panel === target || panel.contains(target))) start = t;
        });
      }
      activate(start, false);
    });
  }

  /* ---------- botones que muestran u ocultan un bloque ---------- */
  function initToggles() {
    $$("[data-toggle-target]").forEach(function (btn) {
      var box = document.getElementById(btn.getAttribute("data-toggle-target"));
      if (!box) return;
      btn.addEventListener("click", function () {
        box.hidden = !box.hidden;
        btn.setAttribute("aria-expanded", box.hidden ? "false" : "true");
      });
    });
  }

  /* ---------- campos que dependen de una lista (solo se ocultan; se siguen enviando) ---------- */
  function initShowSwitch() {
    $$("select[data-show-switch]").forEach(function (sel) {
      var form = sel.closest("form");
      if (!form) return;
      function sync() {
        $$("[data-show-when]", form).forEach(function (f) {
          f.hidden = f.getAttribute("data-show-when").split(/\s+/).indexOf(sel.value) < 0;
        });
      }
      sel.addEventListener("change", sync);
      sync();
    });
  }

  /* ---------- resaltado de la sección visible ---------- */
  function initScrollSpy() {
    $$("[data-scrollspy]").forEach(function (nav) {
      var links = $$('a[href^="#"]', nav);
      var sections = links.map(function (a) { return document.getElementById(a.getAttribute("href").slice(1)); });
      var lockUntil = 0, ticking = false;
      function setActive(id) {
        links.forEach(function (a) { a.classList.toggle("is-active", a.getAttribute("href") === "#" + id); });
      }
      /* Sección activa: la última cuyo inicio ya pasó bajo el encabezado fijo.
         Al llegar al final de la página se activa la última (las secciones
         cortas del final nunca alcanzan la parte superior de la pantalla). */
      function update() {
        ticking = false;
        if (Date.now() < lockUntil) return;
        var offset = nav.getBoundingClientRect().bottom + 24;
        var current = null;
        sections.forEach(function (s) { if (s && s.getBoundingClientRect().top <= offset) current = s.id; });
        var doc = document.documentElement;
        if (window.scrollY + window.innerHeight >= doc.scrollHeight - 4) {
          for (var i = sections.length - 1; i >= 0; i--) if (sections[i]) { current = sections[i].id; break; }
        }
        if (!current && sections[0]) current = sections[0].id;
        if (current) setActive(current);
      }
      window.addEventListener("scroll", function () {
        if (!ticking) { ticking = true; window.requestAnimationFrame(update); }
      }, { passive: true });
      window.addEventListener("resize", update);
      /* Al hacer clic, la pestaña elegida se enciende de inmediato. */
      links.forEach(function (a) {
        a.addEventListener("click", function () {
          setActive(a.getAttribute("href").slice(1));
          lockUntil = Date.now() + 900;
          setTimeout(function () { lockUntil = 0; }, 950);
        });
      });
      update();
    });
  }

  /* ---------- tablas: búsqueda y orden ---------- */
  function initTables() {
    $$("[data-table-search]").forEach(function (input) {
      var table = document.getElementById(input.getAttribute("data-table-search"));
      if (!table) return;
      var empty = $('[data-table-empty="' + table.id + '"]');
      input.addEventListener("input", function () {
        var q = input.value.trim().toLowerCase(), shown = 0;
        $$("tbody tr", table).forEach(function (row) {
          var ok = !q || row.textContent.toLowerCase().indexOf(q) !== -1;
          row.hidden = !ok; if (ok) shown++;
        });
        if (empty) empty.classList.toggle("is-visible", shown === 0);
      });
    });
    $$("[data-table-sort]").forEach(function (select) {
      var table = document.getElementById(select.getAttribute("data-table-sort"));
      if (!table) return;
      function sort() {
        var parts = select.value.split(":"), key = parts[0], dir = parts[1] === "desc" ? -1 : 1;
        var body = table.tBodies[0];
        var rows = $$("tr", body);
        rows.sort(function (a, b) {
          var x = a.getAttribute("data-" + key) || "", y = b.getAttribute("data-" + key) || "";
          if (key === "score") { x = Number(x); y = Number(y); }
          return (x > y ? 1 : x < y ? -1 : 0) * dir;
        });
        rows.forEach(function (r) { body.appendChild(r); });
      }
      select.addEventListener("change", sort);
      sort();
    });
  }

  /* ---------- formulario de análisis ---------- */
  function initScanForm() {
    var form = $("[data-scan-form]");
    if (!form) return;
    var step = $("[data-audit-step]", form);
    var dialog = $("[data-audit-dialog]");
    var confirmed = false;

    function mode() { var m = $('input[name="mode"]:checked', form); return m ? m.value : "passive"; }
    function sync() {
      var isAudit = mode() === "audit";
      if (step) step.setAttribute("data-disabled", isAudit ? "false" : "true");
      var note = $("[data-audit-note]", form);
      if (note) note.textContent = isAudit
        ? "Obligatorio para la auditoría: indica quién autoriza, el contrato y el alcance."
        : "Este paso solo es obligatorio si eliges «Auditoría». En el análisis pasivo puedes omitirlo.";
      var t = $("#target", form).value.trim();
      var set = function (k, v) { var el = $('[data-summary="' + k + '"]'); if (el) el.textContent = v; };
      set("target", t || "Sin definir");
      var m = $('input[name="mode"]:checked', form); set("mode", m ? m.getAttribute("data-label") : "");
      var mo = $('input[name="modules"]:checked', form); set("modules", mo ? mo.getAttribute("data-label") : "");
    }
    form.addEventListener("input", sync);
    form.addEventListener("change", sync);
    sync();

    form.addEventListener("submit", function (e) {
      if (mode() === "audit" && dialog && typeof dialog.showModal === "function" && !confirmed) {
        e.preventDefault();
        ["target", "authorized_by", "contract", "allowed_domains"].forEach(function (k) {
          var src = form.elements[k], out = $('[data-dialog="' + k + '"]', dialog);
          if (out) out.textContent = (src && src.value.trim()) || "Sin indicar";
        });
        dialog.showModal();
        return;
      }
      var btn = $('button[type="submit"]', form);
      if (btn) { btn.setAttribute("aria-busy", "true"); btn.textContent = "Iniciando diagnóstico…"; }
    });
    if (dialog) {
      $("[data-dialog-cancel]", dialog).addEventListener("click", function () { dialog.close(); });
      $("[data-dialog-confirm]", dialog).addEventListener("click", function () {
        confirmed = true; dialog.close();
        if (form.requestSubmit) form.requestSubmit(); else form.submit();
      });
    }
    window.addEventListener("pageshow", function () {
      confirmed = false;
      var btn = $('button[type="submit"]', form);
      if (btn && btn.getAttribute("aria-busy")) { btn.removeAttribute("aria-busy"); btn.textContent = "Iniciar diagnóstico"; }
    });
  }

  /* ---------- progreso del análisis sin recargar ---------- */
  function initJobStatus() {
    var card = $("[data-job-status]");
    var elapsed = $("[data-elapsed]");
    if (elapsed) {
      var since = Date.parse(elapsed.getAttribute("data-since"));
      var tick = function () {
        if (isNaN(since)) return;
        var s = Math.max(0, Math.round((Date.now() - since) / 1000));
        elapsed.textContent = (s >= 60 ? Math.floor(s / 60) + " min " : "") + (s % 60) + " s";
      };
      tick(); setInterval(tick, 1000);
    }
    if (!card || card.getAttribute("data-job-status") !== "running") return;
    var api = card.getAttribute("data-job-api");
    var steps = $$("[data-steps] li");
    var poll = function () {
      fetch(api, { headers: { "Accept": "application/json" }, credentials: "same-origin" })
        .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
        .then(function (job) {
          if (job.status !== "running") { location.reload(); return; }
          var idx = -1;
          steps.forEach(function (li, i) { if (li.getAttribute("data-stage") === job.stage) idx = i; });
          steps.forEach(function (li, i) { li.setAttribute("data-state", i < idx ? "done" : (i === idx ? "current" : "pending")); });
          setTimeout(poll, 3000);
        })
        .catch(function () { setTimeout(poll, 6000); });
    };
    setTimeout(poll, 3000);
  }

  /* ---------- imprimir ---------- */
  function initPrint() {
    $$("[data-print]").forEach(function (b) { b.addEventListener("click", function () { window.print(); }); });
    window.addEventListener("beforeprint", function () { $$("details").forEach(function (d) { d._wasOpen = d.open; d.open = true; }); });
    window.addEventListener("afterprint", function () { $$("details").forEach(function (d) { d.open = !!d._wasOpen; }); });
  }

  /* ---------- objetivos: eliminar del panel (confirmación) y restaurar ---------- */
  function lockSubmit(form, busyText) {
    var btn = form.querySelector('button[type="submit"]');
    if (!btn) return true;
    if (btn.disabled) return false;               // ya se está enviando: evita duplicados
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    if (busyText) { var label = btn.querySelector("span"); (label || btn).textContent = busyText; }
    return true;
  }
  function initTargetActions() {
    $$("form[data-submit-once]").forEach(function (form) {
      form.addEventListener("submit", function (e) { if (!lockSubmit(form, "Procesando…")) e.preventDefault(); });
    });
    // Al volver con «Atrás» el navegador puede restaurar la página con el botón bloqueado.
    window.addEventListener("pageshow", function (e) {
      if (e.persisted) location.reload();
    });

    var dialog = $("[data-delete-dialog]");
    if (dialog && typeof dialog.showModal === "function") {
      var input = $("[data-delete-input]", dialog), name = $("[data-delete-name]", dialog);
      var form = $("[data-delete-form]", dialog), submit = $("[data-delete-submit]", dialog);
      var submitHTML = submit.innerHTML;
      document.addEventListener("click", function (e) {
        var trigger = e.target.closest && e.target.closest("[data-delete-target]");
        if (!trigger) return;
        e.preventDefault();                           // sin JS el enlace lleva a la página de confirmación
        input.value = trigger.getAttribute("data-delete-target");
        name.textContent = trigger.getAttribute("data-delete-name") || input.value;
        submit.disabled = false; submit.removeAttribute("aria-busy"); submit.innerHTML = submitHTML;
        dialog.showModal();
        $("[data-delete-cancel]", dialog).focus();   // el foco inicial en la opción segura
      });
      $("[data-delete-cancel]", dialog).addEventListener("click", function () { dialog.close(); });
      form.addEventListener("submit", function (e) {
        if (!input.value || !lockSubmit(form, "Eliminando…")) e.preventDefault();
      });
    }

    var notice = $("[data-notice]");
    if (notice) {
      toast(notice.getAttribute("data-notice"));
      // Quita ?aviso= de la dirección para que recargar no repita el mensaje.
      if (window.history && history.replaceState && /[?&]aviso=/.test(location.search)) {
        history.replaceState(null, "", location.pathname + location.hash);
      }
    }
  }

  /* ---------- glosario y ayuda contextual en un panel ----------
     Los textos vienen de JSON incrustado por el servidor y se insertan con
     textContent (nunca como HTML). Sin JavaScript, los enlaces van a /ayuda. */
  function readJSON(id) {
    var el = document.getElementById(id);
    if (!el) return {};
    try { return JSON.parse(el.textContent) || {}; } catch (e) { return {}; }
  }
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function initExplain() {
    var dialog = $("[data-explain-dialog]");
    if (!dialog || typeof dialog.showModal !== "function") return;
    var glossary = readJSON("sentinel-glossary"), help = readJSON("sentinel-help");
    var title = $("[data-explain-title]", dialog), body = $("[data-explain-body]", dialog), more = $("[data-explain-more]", dialog);
    var opener = null;

    function showTerm(key) {
      var t = glossary[key];
      if (!t) return false;
      title.textContent = t.term;
      if (t.full) { title.appendChild(document.createTextNode(" ")); title.appendChild(el("span", "sheet-full", t.full)); }
      body.textContent = "";
      var dl = el("dl");
      [["Qué es", t.what], ["Para qué sirve", t.purpose], ["Por qué importa", t.why], ["Ejemplo", t.example], ["Si está mal configurado", t.risk]]
        .forEach(function (row, i) {
          if (!row[1]) return;
          var d = el("div"); d.appendChild(el("dt", null, row[0])); d.appendChild(el("dd", i === 4 ? "risk" : null, row[1])); dl.appendChild(d);
        });
      body.appendChild(dl);
      more.href = "/ayuda#termino-" + encodeURIComponent(key);
      more.textContent = "Ver en el glosario";
      return true;
    }
    function showHelp(key) {
      var h = help[key];
      if (!h) return false;
      title.textContent = h.title;
      body.textContent = "";
      body.appendChild(el("p", null, h.summary));
      if (h.steps && h.steps.length) {
        var ol = el("ol");
        h.steps.forEach(function (s) { ol.appendChild(el("li", null, s)); });
        body.appendChild(ol);
      }
      if (h.tip) body.appendChild(el("p", "guide-tip", h.tip));
      more.href = "/ayuda#guia-" + encodeURIComponent(key);
      more.textContent = "Ver la guía completa";
      return true;
    }
    document.addEventListener("click", function (e) {
      var t = e.target.closest && e.target.closest("[data-term], [data-help]");
      if (!t || e.ctrlKey || e.metaKey || e.shiftKey) return;   // abrir en pestaña nueva sigue funcionando
      var ok = t.hasAttribute("data-term") ? showTerm(t.getAttribute("data-term")) : showHelp(t.getAttribute("data-help"));
      if (!ok) return;                                          // sin datos: el enlace lleva a /ayuda
      e.preventDefault();
      opener = t;
      dialog.showModal();
      var close = $("[data-explain-close]", dialog); if (close) close.focus();
    });
    $$("[data-explain-close]", dialog).forEach(function (b) { b.addEventListener("click", function () { dialog.close(); }); });
    dialog.addEventListener("click", function (e) { if (e.target === dialog) dialog.close(); });   // clic fuera del panel
    dialog.addEventListener("close", function () { if (opener && opener.focus) opener.focus(); });
  }

  /* ---------- centro de ayuda: búsqueda y apertura por ancla ---------- */
  function initHelpCenter() {
    function openHash() {
      if (!location.hash) return;
      var target = document.getElementById(decodeURIComponent(location.hash.slice(1)));
      if (target && target.tagName === "DETAILS" && target.hasAttribute("data-help-item")) {
        target.hidden = false; target.open = true; target.scrollIntoView({ block: "start" });
      } else if (target && target.classList.contains("gcard")) {
        // Tarjeta del glosario: se muestra y se abre su ficha en el panel.
        target.hidden = false; target.scrollIntoView({ block: "center" });
        var b = target.querySelector("[data-term]"); if (b) b.click();
      }
    }
    openHash();
    window.addEventListener("hashchange", openHash);
    var search = $("[data-help-search]");
    if (!search) return;
    var items = $$("[data-help-item]"), empty = $("[data-help-empty]");
    search.addEventListener("input", function () {
      var q = search.value.trim().toLowerCase(), shown = 0;
      items.forEach(function (d) {
        var ok = !q || d.textContent.toLowerCase().indexOf(q) !== -1;
        d.hidden = !ok;
        if (ok) shown++;
        if (q && ok && q.length > 2 && d.tagName === "DETAILS") d.open = true;
      });
      if (empty) empty.hidden = shown !== 0;
    });
  }

  /* ---------- prioridades: vista previa antes / después ----------
     El cálculo lo hace el servidor (/api/prioridades/vista-previa), con la
     misma fórmula que se guarda: el navegador no recalcula nada. */
  function initPriorities() {
    var form = $("[data-prio-form]");
    if (!form) return;
    // Resumen de cada tarjeta: refleja el nivel elegido aunque aún no se guarde.
    var cards = $$("[data-prio-row]", form);
    cards.forEach(function (card) {
      var radios = $$('input[type="radio"]', card), badge = $("[data-prio-badge]", card), meter = $("[data-prio-meter]", card);
      card.addEventListener("change", function () {
        var idx = -1;
        radios.forEach(function (r, i) { if (r.checked) idx = i; });
        if (idx < 0) return;
        var label = $('label[for="' + radios[idx].id + '"]', card);
        if (badge && label) { badge.textContent = "Prioridad: " + label.getAttribute("data-label"); badge.setAttribute("data-level", radios[idx].value); }
        if (meter) $$("i", meter).forEach(function (dot, i) { dot.toggleAttribute("data-on", i < radios.length - 1 - idx); });
      });
    });
    function openFromHash() {
      if (!location.hash) return;
      var c = document.getElementById(decodeURIComponent(location.hash.slice(1)));
      if (c && c.matches("[data-prio-row]")) { c.open = true; c.scrollIntoView({ block: "center" }); }
    }
    openFromHash(); window.addEventListener("hashchange", openFromHash);
    var target = form.getAttribute("data-preview-target"), url = form.getAttribute("data-preview-url");
    var box = $(".prio-preview");
    if (!target || !url || !box) return;
    var pv = function (k) { return $('[data-pv="' + k + '"]', box); };
    var timer = null, seq = 0;

    function query() {
      var params = ["target=" + encodeURIComponent(target)];
      $$('input[type="radio"]:checked', form).forEach(function (r) { params.push(encodeURIComponent(r.name) + "=" + encodeURIComponent(r.value)); });
      return url + "?" + params.join("&");
    }
    function render(d) {
      var before = pv("before") ? Number(pv("before").textContent) : NaN;
      if (pv("after")) pv("after").textContent = d.score == null ? "—" : String(d.score);
      if (pv("after-grade")) pv("after-grade").textContent = d.grade ? "nota " + d.grade : "";
      if (pv("delta")) {
        var delta = (d.score == null || isNaN(before)) ? null : d.score - before;
        pv("delta").textContent = delta == null ? "" : (delta === 0 ? "sin cambio" : (delta > 0 ? "+" : "") + delta);
        pv("delta").setAttribute("data-trend", delta > 0 ? "up" : (delta < 0 ? "down" : "flat"));
      }
      if (pv("none")) pv("none").hidden = d.score != null;
      var top = pv("top");
      if (top) {
        top.textContent = "";
        var rows = (d.breakdown || []).filter(function (a) { return a.custom_points > 0; })
          .sort(function (a, b) { return b.custom_points - a.custom_points; }).slice(0, 5);
        if (!rows.length) top.appendChild(el("li", "muted", "Ningún aspecto resta puntos."));
        rows.forEach(function (a) {
          var li = el("li");
          li.appendChild(el("span", null, a.label));
          li.appendChild(el("b", null, "−" + a.custom_points));
          li.appendChild(document.createTextNode(" "));
          li.appendChild(el("span", "muted small", "(" + a.level_label + ")"));
          top.appendChild(li);
        });
      }
    }
    function refresh() {
      var mine = ++seq;
      box.setAttribute("aria-busy", "true");
      fetch(query(), { headers: { "Accept": "application/json" }, credentials: "same-origin" })
        .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
        .then(function (d) { if (mine === seq) render(d); })
        .catch(function () { if (mine === seq) toast("No se pudo actualizar la vista previa"); })
        .then(function () { if (mine === seq) box.removeAttribute("aria-busy"); });
    }
    form.addEventListener("change", function (e) {
      if (!e.target.matches('input[type="radio"]')) return;
      clearTimeout(timer); timer = setTimeout(refresh, 180);
    });
    form.addEventListener("submit", function (e) {
      var btn = e.submitter || $('button[type="submit"]', form);
      if (btn) btn.setAttribute("aria-busy", "true");
    });
  }

  /* ---------- comparador: agregar / quitar direcciones ---------- */
  function initCompareForm() {
    var form = $("[data-compare-form]");
    if (!form) return;
    var rows = $("[data-url-rows]", form), add = $("[data-url-add]", form), counter = $("[data-compare-count]");
    var max = Number(form.getAttribute("data-max") || 8);
    function count() {
      var n = $$("[data-compare-pick]:checked", form).length;
      $$('input[name="nueva_url"]', form).forEach(function (i) { if (i.value.trim()) n++; });
      if (counter) counter.textContent = String(n);
      if (add) add.disabled = n >= max;
      return n;
    }
    function bindRow(row) {
      var rm = $("[data-url-remove]", row);
      if (rm) rm.addEventListener("click", function () {
        if ($$("[data-url-row]", rows).length > 1) row.remove();
        else { var i = $("input", row); i.value = ""; i.focus(); }
        count();
      });
    }
    $$("[data-url-row]", rows).forEach(bindRow);
    if (add) {
      add.hidden = false;
      add.addEventListener("click", function () {
        var all = $$("[data-url-row]", rows);
        var clone = all[all.length - 1].cloneNode(true);
        var input = $("input", clone), label = $("label", clone), id = "nueva-url-" + (all.length + 1) + "-" + Date.now();
        input.value = ""; input.id = id; if (label) { label.htmlFor = id; label.textContent = "Dirección del sitio " + (all.length + 1); }
        rows.appendChild(clone); bindRow(clone); input.focus(); count();
      });
    }
    form.addEventListener("input", count);
    form.addEventListener("change", count);
    form.addEventListener("submit", function (e) {
      var n = count();
      if (n < 2) { e.preventDefault(); toast("Elige al menos dos sitios"); return; }
      if (n > max) { e.preventDefault(); toast("Máximo " + max + " sitios"); return; }
      if (!lockSubmit(form, "Preparando…")) e.preventDefault();
    });
    count();
  }

  /* ---------- comparador: filtros del resultado ---------- */
  function initCompareFilters() {
    var box = $("[data-compare-filters]");
    if (!box) return;
    var selects = $$("[data-cf]", box), items = $$("[data-cf-item]", box), blocks = $$("[data-cf-site-block]", box);
    var label = $("[data-cf-count]", box), empty = $("[data-cf-empty]", box);
    function val(k) { var s = $('[data-cf="' + k + '"]', box); return s ? s.value : ""; }
    function apply() {
      var site = val("site"), sev = val("sev"), asp = val("aspect"), kind = val("kind"), shown = 0;
      items.forEach(function (it) {
        var ok = (!site || it.getAttribute("data-sites").indexOf(" " + site + " ") !== -1) &&
                 (!sev || it.getAttribute("data-sev") === sev) &&
                 (!asp || it.getAttribute("data-aspect") === asp) &&
                 (!kind || it.getAttribute("data-kind") === kind);
        it.hidden = !ok; if (ok) shown++;
      });
      blocks.forEach(function (b) {
        b.hidden = (!!site && b.getAttribute("data-cf-site-block") !== site) || kind === "shared";
        if (site && !b.hidden) b.open = true;
      });
      var filtered = site || sev || asp || kind;
      if (label) label.textContent = filtered ? shown + " problema(s) coinciden" : "";
      if (empty) empty.hidden = shown !== 0;
    }
    selects.forEach(function (s) { s.addEventListener("change", apply); });
  }

  /* ---------- historial: filtro por estado ---------- */
  function initTrack() {
    var box = $("[data-track]");
    if (!box) return;
    var buttons = $$("[data-track-filter]", box), rows = $$("tr[data-status]", box);
    function detailOf(row) { return $('[data-track-detail="' + row.getAttribute("data-track-row") + '"]', box); }
    buttons.forEach(function (b) {
      b.addEventListener("click", function () {
        var f = b.getAttribute("data-track-filter");
        buttons.forEach(function (o) { o.setAttribute("aria-pressed", o === b ? "true" : "false"); });
        rows.forEach(function (r) {
          r.hidden = !!f && r.getAttribute("data-status") !== f;
          var det = detailOf(r), btn = $("[data-track-toggle]", r);
          if (det && r.hidden) { det.hidden = true; if (btn) btn.setAttribute("aria-expanded", "false"); }
        });
      });
    });
    $$("[data-track-toggle]", box).forEach(function (btn) {
      btn.addEventListener("click", function () {
        var det = $('[data-track-detail="' + btn.getAttribute("data-track-toggle") + '"]', box);
        if (!det) return;
        var open = det.hidden;
        det.hidden = !open;
        btn.setAttribute("aria-expanded", open ? "true" : "false");
      });
    });
  }

  /* ---------- historial: línea de tiempo seleccionable ---------- */
  function initVersionTimeline() {
    var box = $("[data-vtimeline]");
    if (!box) return;
    var panels = $$("[data-vt-panel]", box), chips = $$(".vt-chip[data-vt-select]", box);
    function select(id, focusChip) {
      if (!$('[data-vt-panel="' + id + '"]', box)) return;
      panels.forEach(function (p) { p.hidden = p.getAttribute("data-vt-panel") !== id; });
      chips.forEach(function (c) {
        var on = c.getAttribute("data-vt-select") === id;
        c.setAttribute("aria-selected", on ? "true" : "false");
        c.tabIndex = on ? 0 : -1;
        if (on && focusChip) c.focus();
        if (on) c.parentNode.scrollLeft = c.offsetLeft - c.parentNode.clientWidth / 2;
      });
      $$(".evo-point[data-vt-select]", box).forEach(function (pt) {
        pt.classList.toggle("is-selected", pt.getAttribute("data-vt-select") === id);
      });
    }
    $$("[data-vt-select]", box).forEach(function (el) {
      el.addEventListener("click", function () { select(el.getAttribute("data-vt-select"), false); });
      el.addEventListener("keydown", function (e) {
        var i = chips.indexOf(el), n = null;
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); select(el.getAttribute("data-vt-select"), false); return; }
        if (i < 0) return;
        if (e.key === "ArrowRight") n = chips[Math.min(i + 1, chips.length - 1)];
        if (e.key === "ArrowLeft") n = chips[Math.max(i - 1, 0)];
        if (e.key === "Home") n = chips[0];
        if (e.key === "End") n = chips[chips.length - 1];
        if (n) { e.preventDefault(); select(n.getAttribute("data-vt-select"), true); }
      });
    });
    var current = chips.filter(function (c) { return c.getAttribute("aria-selected") === "true"; })[0] || chips[chips.length - 1];
    if (current) select(current.getAttribute("data-vt-select"), null);
  }

  /* ---------- historial: elegir versiones a comparar ---------- */
  function initVersionPick() {
    $$("[data-version-pick]").forEach(function (form) {
      var boxes = $$('input[name="v"]', form), btn = $("[data-pick-submit]", form), hint = $("[data-pick-hint]", form);
      if (!btn) return;
      function update() {
        var n = boxes.filter(function (b) { return b.checked; }).length;
        btn.disabled = n < 2;
        if (hint) hint.textContent = n < 2 ? "Marca dos o más versiones para compararlas." : n + " versiones seleccionadas.";
      }
      boxes.forEach(function (b) { b.addEventListener("change", update); });
      update();
    });
  }

  function ready(fn) { if (document.readyState !== "loading") fn(); else document.addEventListener("DOMContentLoaded", fn); }
  ready(function () {
    initTheme(); initMenus(); initTabs(); initToggles(); initShowSwitch(); initFindings(); initScrollSpy(); initTargetActions();
    initTables(); initScanForm(); initJobStatus(); initPrint(); bindCopy(document);
    initExplain(); initHelpCenter(); initPriorities(); initCompareForm(); initCompareFilters(); initTrack();
    initVersionTimeline(); initVersionPick(); initCreditCost();
  });

  /* Costo en créditos del análisis elegido (el servidor vuelve a calcularlo al iniciar). */
  function initCreditCost() {
    var box = document.querySelector("[data-credit-cost]");
    if (!box) return;
    var form = box.closest("form") || document;
    var costs; try { costs = JSON.parse(box.getAttribute("data-credit-cost")); } catch (e) { return; }
    var out = box.querySelector("[data-credit-value]");
    function update() {
      var mode = form.querySelector('input[name="mode"]:checked');
      var mods = form.querySelector('input[name="modules"]:checked');
      var key = (mode ? mode.value : "passive") + "|" + (mods ? mods.value : "all");
      if (out && key in costs) out.textContent = costs[key];
    }
    form.addEventListener("change", function (e) {
      if (e.target && (e.target.name === "mode" || e.target.name === "modules")) update();
    });
    update();
  }
})();
