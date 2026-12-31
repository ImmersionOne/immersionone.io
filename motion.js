{
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const root = document.documentElement, body = document.body, top = $('.top');
  const OUT = 'cubic-bezier(.16,1,.3,1)', INOUT = 'cubic-bezier(.76,0,.24,1)', HOLD = 50;
  const still = matchMedia('(prefers-reduced-motion: reduce)'), desktop = matchMedia('(hover: hover) and (pointer: fine)');
  const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x)), mix = (a, b, t) => a + (b - a) * t;
  const add = (cls, parent = body, tag = 'div') => { const e = document.createElement(tag); e.className = cls; e.setAttribute('aria-hidden', 'true'); parent.append(e); return e; };

  // One rAF loop per effect; the return value stops it.
  const loop = f => { let id, on = true; const tick = t => { if (on && f(t) !== false) id = requestAnimationFrame(tick); }; id = requestAnimationFrame(tick); return () => { on = false; cancelAnimationFrame(id); }; };

  // Wraps text in word spans, and in letter spans when asked. Screen readers keep the plain text.
  const split = (el, letters = true) => {
    const old = el.innerHTML, parts = [], walk = document.createTreeWalker(el, NodeFilter.SHOW_TEXT), texts = [];
    while (walk.nextNode()) texts.push(walk.currentNode);
    for (const t of texts) {
      const f = document.createDocumentFragment();
      for (const word of t.data.split(/(\s+)/)) {
        if (!word.trim()) { f.append(word); continue; }
        const w = document.createElement('span'); w.className = 'wd';
        if (!letters) { w.textContent = word; parts.push(w); f.append(w); continue; }
        const read = document.createElement('span'); read.textContent = word;
        read.style.cssText = 'position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)';
        const show = document.createElement('span'); show.setAttribute('aria-hidden', 'true');
        for (const ch of word) { const c = document.createElement('span'); c.className = 'ch'; c.textContent = ch; parts.push(c); show.append(c); }
        w.append(read, show); f.append(w);
      }
      t.replaceWith(f);
    }
    return { parts, undo: () => { el.innerHTML = old; } };
  };

  // Opening: the page splits while the text unscrambles.
  const decrypt = (v, wait = 0) => {
    const glyphs = '#$%&*+=<>/\\[]{}01', items = [], undo = [];
    const targets = v.classList.contains('home') ? [$('h1', v), $('.quote', v), ...$$('.links a', v)] : [$('h1', v)];
    for (const el of targets) {
      const s = split(el), slow = parseFloat(getComputedStyle(el).fontSize) > 60 ? 50 : 12;
      const widths = s.parts.map(c => c.getBoundingClientRect().width);
      el.classList.add('lock'); undo.push(() => { el.classList.remove('lock'); s.undo(); });
      s.parts.forEach((c, i) => { c.style.width = widths[i] + 'px'; items.push({ c, real: c.textContent, at: wait + 120 + i * slow }); });
    }
    const end = Math.max(...items.map(i => i.at)) + 60;
    let start, last = 0;
    const stop = loop(t => {
      start ??= t; const now = t - start;
      if (now - last < 45 && now < end) return;
      last = now;
      for (const i of items) {
        const done = now > i.at;
        i.c.textContent = done ? i.real : glyphs[Math.random() * glyphs.length | 0];
        i.c.style.opacity = done ? 1 : .45;
      }
      if (now >= end) { undo.forEach(f => f()); undo.length = 0; return false; }
    });
    return () => { stop(); undo.forEach(f => f()); };
  };

  const curtain = v => {
    const c = add('cover'), l = add('half', c), r = add('half', c);
    const o = { duration: 700, delay: HOLD, easing: INOUT, fill: 'both' };
    const anims = [l.animate({ transform: 'translateX(-101%)' }, o), r.animate({ transform: 'translateX(101%)' }, o),
      v.firstElementChild.animate([{ transform: 'scale(1.14)', opacity: 0 }, { transform: 'none', opacity: 1 }], { duration: 850, delay: HOLD, easing: OUT, fill: 'backwards' })];
    anims[0].finished.then(() => c.remove(), () => {});
    return () => { anims.forEach(a => a.cancel()); c.remove(); };
  };

  // Desktop homepage: a light follows the mouse and shows lab commands behind the text.
  const torch = () => {
    const code = add('code', body, 'pre'), dark = add('dark');
    const lines = ['ssh labadmin@SERVER_IP', 'sudo ufw default deny incoming', 'sudo ufw enable', 'tailscale up', 'docker compose up -d', 'python3 check_model.py', 'sha256sum model.gguf', 'ollama run', 'PermitRootLogin no', 'PasswordAuthentication no'];
    let s = ''; for (let i = 0; s.length < innerWidth * innerHeight / 210; i++) s += lines[i * 7 % lines.length] + '   ';
    code.textContent = s;
    let x, y, m;
    const move = e => {
      if (e.pointerType === 'touch') return;
      if (!m) { x = e.clientX; y = e.clientY; for (const el of [code, dark]) el.classList.add('lit'); }
      m = { x: e.clientX, y: e.clientY };
    };
    addEventListener('pointermove', move, { passive: true });
    const stop = loop(() => { if (!m) return; x = mix(x, m.x, .12); y = mix(y, m.y, .12); for (const el of [code, dark]) { el.style.setProperty('--x', x + 'px'); el.style.setProperty('--y', y + 'px'); } });
    return () => { stop(); removeEventListener('pointermove', move); code.remove(); dark.remove(); };
  };

  // Homepage scroll: the lines and the first screen rise at different speeds, one sentence lights up, then the latest posts arrive.
  const scroll = v => {
    const path = $('.rays path'), links = $('.links', v), name = $('header', v), cue = $('.cue', v), line = $('.line', v), text = split($('.line span', v), false);
    const seen = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) e.target.classList.add('in'); }), { rootMargin: '0px 0px 12% 0px' });
    v.classList.add('moving'); $$('.latest li', v).forEach(li => seen.observe(li));
    let rise = 0;
    const stop = loop(() => {
      const h = innerHeight, p = clamp(scrollY / h), r = line.getBoundingClientRect();
      rise = mix(rise, scrollY * .45 / Math.max(innerWidth / 1440, h / 900), .14);
      path.setAttribute('transform', `translate(0 ${(-rise).toFixed(2)})`);
      links.style.transform = `translateY(${(-p * h * .18).toFixed(1)}px)`; name.style.transform = `translateY(${(p * h * .16).toFixed(1)}px)`;
      links.style.opacity = name.style.opacity = 1 - clamp(p * 1.5 - .4); cue.style.opacity = 1 - clamp(p * 5);
      root.style.setProperty('--torch', 1 - clamp(p * 2));
      const lit = text.parts.length * clamp((h * .5 - r.top) / (h * .5 + (r.height - h) * .8));
      text.parts.forEach((w, i) => { w.style.opacity = i < lit ? 1 : .18; });
    });
    return () => { stop(); seen.disconnect(); text.undo(); v.classList.remove('moving'); path.removeAttribute('transform'); root.style.removeProperty('--torch'); for (const e of [links, name, cue]) e.style.transform = e.style.opacity = ''; };
  };

  // Every page is its own file. The clicked link's place is remembered, the next page loads, and the title grows from there.
  const view = $('main'), home = view.classList.contains('home'), store = (() => { try { return sessionStorage; } catch { return null; } })();
  let cleanups = [], gone = [], ghost, busy = false;
  const clean = () => { cleanups.forEach(f => f()); cleanups = []; };
  const enter = opening => {
    clean();
    if (still.matches) return;
    if (opening) cleanups.push(decrypt(view, home ? HOLD + 200 : 0));
    if (opening && home) cleanups.push(curtain(view));
    if (home) cleanups.push(scroll(view));
    if (home && desktop.matches) cleanups.push(torch());
  };
  const dress = (el, like) => { const s = getComputedStyle(like); for (const k of ['fontFamily', 'fontSize', 'fontWeight', 'lineHeight', 'letterSpacing', 'textWrap', 'color']) el.style[k] = s[k]; };

  const leave = async (a, url) => {
    busy = true;
    const r = a.getBoundingClientRect(), small = parseFloat(getComputedStyle(a).fontSize);
    try { store?.setItem('from', JSON.stringify({ x: r.x, mid: r.y + r.height / 2, small, path: url.pathname, at: Date.now() })); } catch {}
    ghost = add('fly'); dress(ghost, a); ghost.innerHTML = a.innerHTML; ghost.style.width = r.width + 1 + 'px';
    ghost.style.transform = `translate(${r.x}px,${r.y + parseFloat(getComputedStyle(a).paddingTop)}px)`;
    a.style.visibility = 'hidden';
    gone = [view, top].filter(Boolean).map(e => e.animate({ opacity: 0 }, { duration: 120, fill: 'both', easing: 'ease-out' }));
    await gone[0].finished.catch(() => {});
    a.style.visibility = '';
    location.assign(url);
  };
  const arrive = from => {
    const h = $('h1', view), b = h.getBoundingClientRect(), size = parseFloat(getComputedStyle(h).fontSize), k = from.small / size, fly = add('fly');
    dress(fly, h); fly.innerHTML = h.innerHTML; fly.style.width = b.width + 1 + 'px'; h.style.visibility = 'hidden';
    const rest = [top, ...$$(':scope > :not(h1), .front > :not(header), header > :not(h1)', view)].filter(Boolean);
    rest.forEach((e, i) => e.animate([{ opacity: 0, transform: 'translateY(28px)' }, { opacity: 1, transform: 'none' }], { duration: 380, delay: 120 + Math.min(i, 6) * 25, easing: OUT, fill: 'backwards' }));
    const done = () => { h.style.visibility = ''; fly.remove(); };
    fly.animate({ transform: [`translate(${from.x}px,${from.mid - size * .55 * k}px) scale(${k})`, `translate(${b.x}px,${b.y}px) scale(1)`] }, { duration: 480, easing: INOUT, fill: 'both' }).finished.then(done, done);
  };

  document.addEventListener('click', e => {
    const a = e.target.closest('a[href]');
    if (!a || e.defaultPrevented || e.button || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || a.target || still.matches) return;
    const url = new URL(a.href);
    if (url.origin !== location.origin || !url.pathname.endsWith('/') || url.pathname === location.pathname) return;
    e.preventDefault();
    if (!busy) leave(a, url);
  });
  // Pictures in posts open large. Without scripts the link simply opens the picture.
  document.addEventListener('click', e => {
    const a = e.target.closest('a.zoom');
    if (!a || e.button || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    const pic = $('img', a), box = document.createElement('dialog'), img = document.createElement('img'), shut = document.createElement('button');
    const natural = +pic.getAttribute('width'), ratio = natural / pic.getAttribute('height'), shown = pic.getBoundingClientRect().width;
    // Fit the screen, but never open smaller than is readable: then the picture scrolls instead.
    const fit = Math.min(natural, root.clientWidth * .96, innerHeight * .9 * ratio), least = Math.min(natural, ratio > 1 ? 900 : shown * 1.6);
    box.className = 'big'; shut.textContent = 'Close'; img.src = a.href; img.alt = pic.alt; img.width = Math.round(Math.max(fit, least)); img.style.aspectRatio = ratio;
    box.append(shut, img); body.append(box);
    box.addEventListener('click', () => box.close());
    box.addEventListener('close', () => { box.remove(); root.style.overflow = ''; });
    root.style.overflow = 'hidden'; box.showModal();
  });
  // The back button can bring this page back exactly as it was left.
  addEventListener('pageshow', e => { if (e.persisted) { gone.forEach(g => g.cancel()); ghost?.remove(); busy = false; try { store?.removeItem('from'); } catch {} } });
  let width = innerWidth;
  addEventListener('resize', () => { if (innerWidth !== width) { width = innerWidth; if (!busy) enter(false); } });
  still.addEventListener('change', () => enter(false));

  // The opening plays once per visit, on the first page.
  document.fonts.ready.then(() => {
    let from, seen = true;
    try { from = JSON.parse(store.getItem('from')); store.removeItem('from'); seen = !!store.getItem('seen'); store.setItem('seen', '1'); } catch {}
    const moved = from && from.path === location.pathname && Date.now() - from.at < 10000 && !scrollY && !still.matches;
    root.classList.remove('wait');
    enter(!seen && !moved && !scrollY);
    if (moved) arrive(from);
  });
}
