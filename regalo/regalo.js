// Elecciones solo en memoria de la página: no se guardan ni se envían.
(function () {
  var IA = {
    chatgpt: { t: 'Abrir Jano en ChatGPT', u: 'https://chatgpt.com/share/6b197236-94e8-83eb-8b79-0df6745f857e',
      h: 'Inicia sesión y pulsa «Continuar esta conversación». Después escribe «Hola». Vuelve siempre a ese chat para tus revisiones.' },
    gemini: { t: 'Abrir Jano en Gemini', u: 'https://share.gemini.google/x6T3p45l7wkK',
      h: 'Inicia sesión con tu cuenta de Google y pulsa «Continuar este chat». Hay que ser mayor de 18 años.' },
    claude: { t: 'Abrir Jano en Claude', u: '/regalo/claude/',
      h: 'Se abre Claude con Jano ya escrito: solo pulsa Enviar. Luego ponle al chat el nombre «Jano».' },
    otra: { t: 'Copiar el texto de Jano', copy: 'p0',
      h: 'Pégalo en un chat nuevo de tu IA y cuéntale qué has cambiado.' }
  };
  var PAGO = {"chatgpt": "<strong>ChatGPT Plus o Pro:</strong> pídele a Jano «crea los recordatorios»: te pondrá una tarea a la hora exacta para cada revisión. Si conectas Google Calendar (Configuración › Apps), te deja las tres revisiones en tu calendario.", "gemini": "<strong>Google AI Pro:</strong> pídele a Jano «avísame el día de la revisión»: puede programarte el aviso a la hora exacta. Y con Gemini en Google Sheets puedes trabajar tu registro en tu hoja.", "claude": "<strong>Claude Pro o Max:</strong> con Claude Code (incluido en tu plan) puedes crearte tu propio Jano en tu ordenador: un Excel que se rellena solo y un aviso el día de cada revisión. Mira el bonus más abajo."};
  var st = { ia: null, pago: null };
  var $ = function (id) { return document.getElementById(id); };
  var go = $('go'), btn = $('go-btn');

  function render() {
    if (!st.ia) return;
    var c = IA[st.ia];
    go.hidden = false;
    btn.textContent = c.t;
    if (c.copy) {
      btn.removeAttribute('target'); btn.setAttribute('href', '#'); btn.setAttribute('role', 'button'); btn.dataset.copy = c.copy;
    } else {
      btn.setAttribute('href', c.u); btn.setAttribute('target', '_blank'); btn.removeAttribute('role'); delete btn.dataset.copy;
    }
    $('go-help').textContent = c.h;
    var paid = st.pago === 'si' && PAGO[st.ia];
    $('box-pago').hidden = !paid;
    if (paid) $('pago-txt').innerHTML = PAGO[st.ia];
    $('box-free').hidden = !(st.pago === 'no' || st.pago === 'nose');
  }

  function pick(group, val, el) {
    document.querySelectorAll('[data-' + group + ']').forEach(function (b) { b.setAttribute('aria-pressed', b === el ? 'true' : 'false'); });
    st[group] = val;
    render();
  }
  document.querySelectorAll('[data-ia]').forEach(function (b) { b.addEventListener('click', function () { pick('ia', b.dataset.ia, b); }); });
  document.querySelectorAll('[data-pago]').forEach(function (b) { b.addEventListener('click', function () { pick('pago', b.dataset.pago, b); }); });


  // Pantallas: newsletter → lanzamiento de Jano → regalo.
  var screens = ['newsletter', 'jano', 'regalo'];
  function show(id) {
    screens.forEach(function (s) { $(s).hidden = s !== id; });
    var n = screens.indexOf(id) + 1;
    $('prog-t').textContent = n === 3 ? 'Paso 3 de 3 · tu regalo' : 'Paso ' + n + ' de 3';
    $('prog-b').style.width = (n * 100 / 3) + '%';
    window.scrollTo(0, 0);
    var h = $(id).querySelector('h1'); if (h) h.focus({ preventScroll: true });
  }
  var h0 = location.hash.slice(1); show(screens.indexOf(h0) >= 0 ? h0 : 'newsletter');
  document.querySelectorAll('[data-goto]').forEach(function (a) {
    a.addEventListener('click', function (e) { e.preventDefault(); show(a.dataset.goto); });
  });
  function stamp(f) {
    return fetch('/token.php', { cache: 'no-store' }).then(function (r) { return r.json(); })
      .then(function (d) { f.elements.t.value = d.t; f.elements.s.value = d.s; });
  }
  document.querySelectorAll('form.sub-form').forEach(function (f) {
    var ready = stamp(f).catch(function () {});
    var err = f.querySelector('.err'), btn = f.querySelector('button[type=submit]');
    f.addEventListener('submit', function (e) {
      e.preventDefault();
      err.textContent = '';
      if (!f.elements.email.checkValidity()) { err.textContent = 'Ese correo no parece válido. ¿Le falta la @ o el punto?'; f.elements.email.focus(); return; }
      if (!f.elements.privacidad.checked) { err.textContent = 'Marca la casilla de consentimiento para que pueda escribirte.'; return; }
      btn.disabled = true; btn.textContent = 'Enviando…';
      ready.then(function () { return f.elements.s.value ? null : stamp(f); }).then(function () {
        return fetch(f.action, { method: 'POST', body: new FormData(f), headers: { Accept: 'application/json' } });
      }).then(function (r) { return r.json(); }).then(function (d) {
        if (!d.ok) throw new Error((d.errors || []).join(' '));
        toast('¡Hecho! Revisa tu correo para confirmar.');
        var next = $('email-jano');
        if (f.dataset.lista === 'newsletter' && next && !next.value) next.value = f.elements.email.value;
        show(f.dataset.next);
      }).catch(function (x) {
        err.textContent = x.message || 'No se ha podido enviar. Inténtalo otra vez o pulsa Pasar.';
        ready = stamp(f).catch(function () {});
      }).then(function () { btn.disabled = false; btn.textContent = btn.dataset.label; });
    });
  });

  var toastT;
  function toast(msg) { var t = $('toast'); t.textContent = msg; t.classList.add('on'); clearTimeout(toastT); toastT = setTimeout(function () { t.classList.remove('on'); }, 2200); }
  function copy(id) {
    var text = $(id).textContent;
    var ok = function () { toast('¡Copiado! Ahora pégalo en tu IA'); };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(ok, function () { fallback(text) && ok(); });
    } else if (fallback(text)) { ok(); }
  }
  function fallback(text) {
    var ta = document.createElement('textarea'); ta.value = text; ta.setAttribute('readonly', '');
    ta.style.position = 'fixed'; ta.style.opacity = '0'; document.body.appendChild(ta); ta.select();
    var r = false; try { r = document.execCommand('copy'); } catch (e) {} document.body.removeChild(ta);
    if (!r) toast('No he podido copiarlo. Mantén pulsado para copiar.');
    return r;
  }
  document.addEventListener('click', function (e) {
    var el = e.target.closest('[data-copy]');
    if (!el) return;
    e.preventDefault();
    copy(el.dataset.copy);
  });
})();
