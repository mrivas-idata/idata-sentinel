/* IDATA Sentinel — movimiento de la página de presentación.
   Solo transform/opacity y variables CSS; se desactiva con "reducir movimiento". */
(function () {
  "use strict";
  var RM = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
  var FINE = window.matchMedia && matchMedia("(pointer: fine)").matches;
  var root = document.documentElement;
  var $ = function (s, c) { return (c || document).querySelector(s); };
  var $$ = function (s, c) { return Array.prototype.slice.call((c || document).querySelectorAll(s)); };
  var clamp = function (v, a, b) { return Math.max(a, Math.min(b, v)); };

  /* Menú móvil */
  var nav = $("[data-l-nav]"), burger = $("[data-l-burger]"), menu = $("#l-menu");
  function setOpen(open) {
    if (!menu || !burger) return;
    menu.classList.toggle("is-open", open);
    burger.setAttribute("aria-expanded", open ? "true" : "false");
    burger.querySelector(".sr").textContent = open ? "Cerrar menú" : "Abrir menú";
  }
  if (burger) burger.addEventListener("click", function () { setOpen(!menu.classList.contains("is-open")); });
  if (menu) menu.addEventListener("click", function (e) { if (e.target.closest("a")) setOpen(false); });
  document.addEventListener("keydown", function (e) { if (e.key === "Escape") setOpen(false); });

  /* Aparición escalonada: cada elemento espera según su lugar entre sus hermanos */
  var items = $$(".reveal");
  items.forEach(function (el) {
    var sibs = $$(":scope > .reveal", el.parentElement);
    el.style.setProperty("--rd", Math.min(sibs.indexOf(el) * 0.1, 0.6) + "s");
  });
  function counter(el) {
    var end = parseInt(el.getAttribute("data-count"), 10), t0 = null;
    if (RM || !end) return;
    (function tick(t) {
      if (!t0) t0 = t;
      var k = clamp((t - t0) / 1600, 0, 1);
      el.textContent = String(Math.round(end * (1 - Math.pow(1 - k, 3))));
      if (k < 1) requestAnimationFrame(tick);
    })(performance.now());
  }
  function show(el) {
    el.classList.add("is-in");
    $$("[data-count]", el).forEach(counter);
  }
  if (!("IntersectionObserver" in window) || RM) {
    items.forEach(function (el) { el.classList.add("is-in"); });
  } else {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) { if (en.isIntersecting) { show(en.target); io.unobserve(en.target); } });
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.12 });
    items.forEach(function (el) { io.observe(el); });
  }

  /* Luz que sigue al cursor dentro de las tarjetas */
  if (FINE) {
    $$("[data-spot]").forEach(function (el) {
      el.addEventListener("pointermove", function (e) {
        var r = el.getBoundingClientRect();
        el.style.setProperty("--mx", (e.clientX - r.left) + "px");
        el.style.setProperty("--my", (e.clientY - r.top) + "px");
      });
    });
  }

  /* La vista del producto se inclina levemente hacia el cursor */
  var hero = $("[data-hero]"), tilt = $("[data-tilt] .l-mock");
  if (hero && tilt && FINE && !RM) {
    var pend = false, rx = 0, ry = 0;
    hero.addEventListener("pointermove", function (e) {
      var r = hero.getBoundingClientRect();
      rx = ((e.clientX - r.left) / r.width - 0.5) * 10;
      ry = -((e.clientY - r.top) / r.height - 0.5) * 8;
      if (!pend) { pend = true; requestAnimationFrame(function () { tilt.style.setProperty("--rx", rx.toFixed(2)); tilt.style.setProperty("--ry", ry.toFixed(2)); pend = false; }); }
    });
    hero.addEventListener("pointerleave", function () { tilt.style.setProperty("--rx", 0); tilt.style.setProperty("--ry", 0); });
  }

  /* Desplazamiento: barra de progreso, menú activo, luz por sección y línea de pasos */
  var lit = $$("[data-light]");
  var spy = $$("[data-spy]");
  var targets = spy.map(function (a) { return document.getElementById(a.getAttribute("data-spy")); });
  var steps = $("[data-steps]"), stepItems = steps ? $$("li", steps) : [];
  var aurora = $(".l-aurora");
  var ticking = false;

  function update() {
    ticking = false;
    var vh = window.innerHeight, y = window.scrollY, doc = document.documentElement.scrollHeight;
    root.style.setProperty("--scroll", doc > vh ? (y / (doc - vh)).toFixed(4) : 0);
    if (nav) nav.classList.toggle("is-scrolled", y > 10);

    var active = -1;
    targets.forEach(function (t, i) { if (t && t.getBoundingClientRect().top <= 140) active = i; });
    if (y + vh >= doc - 4) active = targets.length - 1;
    spy.forEach(function (a, i) { a.classList.toggle("is-active", i === active); });

    lit.forEach(function (s) {
      var r = s.getBoundingClientRect();
      if (r.bottom < -100 || r.top > vh + 100) return;
      var p = clamp((vh - r.top) / (vh + r.height), 0, 1);
      s.style.setProperty("--lit", (RM ? 1 : Math.sin(p * Math.PI)).toFixed(3));
      s.style.setProperty("--gx", (20 + p * 60).toFixed(1) + "%");
    });

    if (steps) {
      var sr = steps.getBoundingClientRect();
      var fill = RM ? 1 : clamp((vh * 0.75 - sr.top) / (sr.height * 0.6), 0, 1);
      steps.style.setProperty("--fill", fill.toFixed(3));
      stepItems.forEach(function (li, i) { li.classList.toggle("is-on", fill >= i / Math.max(stepItems.length - 1, 1) - 0.02); });
    }

    if (aurora && !RM && y < vh * 1.3) aurora.style.transform = "translate3d(0," + (y * 0.3).toFixed(1) + "px,0)";
  }
  function onScroll() { if (!ticking) { ticking = true; requestAnimationFrame(update); } }
  window.addEventListener("scroll", onScroll, { passive: true });
  window.addEventListener("resize", onScroll);
  update();
})();

/* Demostración del producto (datos de ejemplo): avanza sola mientras está a la vista;
   se puede pausar o recorrer con las pestañas (clic o flechas del teclado). */
(function () {
  "use strict";
  var demo = document.querySelector("[data-demo]");
  if (!demo) return;
  var RM = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
  var q = function (s) { return Array.prototype.slice.call(demo.querySelectorAll(s)); };
  var tabs = q("[data-demo-tab]"), panels = q("[data-demo-panel]"), steps = q("[data-demo-step]");
  var finds = q(".l-finds li"), play = demo.querySelector("[data-demo-play]");
  var pct = demo.querySelector("[data-demo-pct]"), bar = demo.querySelector("[data-demo-bar]");
  var DUR = [5600, 7000, 8000];
  var idx = 0, playing = !RM, visible = false, elapsed = 0, last = 0, raf = 0;

  function setRun(p) {
    if (pct) pct.textContent = Math.round(p * 100) + "%";
    if (bar) bar.style.setProperty("--pct", p.toFixed(3));
    var n = steps.length, at = p * n;
    steps.forEach(function (li, i) {
      li.classList.toggle("is-done", at >= i + 1);
      li.classList.toggle("is-run", at >= i && at < i + 1);
    });
    demo.classList.toggle("is-done", p >= 1);
  }
  function setOpen(k) { finds.forEach(function (li, i) { li.classList.toggle("is-open", i === k); }); }

  function paint() {
    var f = Math.min(1, elapsed / DUR[idx]);
    tabs[idx].style.setProperty("--prog", playing ? f.toFixed(3) : "1");
    if (idx === 0) setRun(Math.min(1, elapsed / (DUR[0] * 0.85)));
    if (idx === 2) setOpen(Math.min(finds.length - 1, Math.floor(elapsed / 1800)));
    return f;
  }
  function loop(now) {
    raf = 0;
    elapsed += last ? now - last : 0; last = now;
    var f = paint();
    if (f >= 1 && playing) { show((idx + 1) % panels.length, false); }
    else if (f >= 1 && !playing) { return; }
    if (visible) raf = requestAnimationFrame(loop);
  }
  function kick() { if (!raf && visible && !RM) { last = 0; raf = requestAnimationFrame(loop); } }

  function show(i, focus) {
    idx = i; elapsed = 0;
    tabs.forEach(function (t, k) {
      var on = k === i;
      t.setAttribute("aria-selected", on ? "true" : "false");
      t.tabIndex = on ? 0 : -1;
      t.style.setProperty("--prog", "0");
      if (on && focus) t.focus();
    });
    panels.forEach(function (p, k) { p.hidden = k !== i; p.classList.remove("is-play"); p.classList.toggle("is-on", k === i); });
    var p = panels[i];
    void p.offsetWidth; // reinicia las transiciones
    requestAnimationFrame(function () { p.classList.add("is-play"); });
    if (RM) { elapsed = DUR[i]; paint(); setOpen(i === 2 ? 0 : -1); if (i === 0) setRun(1); return; }
    paint(); kick();
  }
  function setPlaying(on) {
    playing = on;
    if (play) play.setAttribute("aria-pressed", on ? "false" : "true");
    if (on && elapsed >= DUR[idx]) show((idx + 1) % panels.length, false); else { paint(); kick(); }
  }

  tabs.forEach(function (t, k) {
    t.addEventListener("click", function () { setPlaying(false); show(k, false); });
    t.addEventListener("keydown", function (e) {
      var n = tabs.length, to = null;
      if (e.key === "ArrowRight" || e.key === "ArrowDown") to = (k + 1) % n;
      else if (e.key === "ArrowLeft" || e.key === "ArrowUp") to = (k - 1 + n) % n;
      else if (e.key === "Home") to = 0; else if (e.key === "End") to = n - 1;
      if (to === null) return;
      e.preventDefault(); setPlaying(false); show(to, true);
    });
  });
  if (play) play.addEventListener("click", function () { setPlaying(!playing); });

  if (RM) { if (play) play.setAttribute("aria-pressed", "true"); show(0, false); return; }
  if ("IntersectionObserver" in window) {
    new IntersectionObserver(function (es) {
      visible = es[0].isIntersecting;
      if (visible) kick(); else if (raf) { cancelAnimationFrame(raf); raf = 0; }
    }, { threshold: 0.35 }).observe(demo);
  } else { visible = true; }
  show(0, false);
})();
