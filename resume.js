{
  // Resume lock. The page holds only an encrypted link; the right password decrypts it in this browser and nothing is sent anywhere.
  const page = document.querySelector('[data-v="resume"]'), form = page.querySelector('form'), input = page.querySelector('input'), say = page.querySelector('.say');
  const wall = page.querySelector('.wall'), vault = page.querySelector('.vault'), box = JSON.parse(page.querySelector('script').textContent);
  const still = matchMedia('(prefers-reduced-motion: reduce)'), glyphs = '0123456789ABCDEF#$%&*+=<>/[]{}';
  const any = () => glyphs[Math.random() * glyphs.length | 0], bytes = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  let cells = [], cols = 0, state = 'locked', id;

  const build = () => {
    const probe = document.createElement('i'); probe.textContent = '0'; wall.replaceChildren(probe);
    cols = Math.max(12, Math.floor(wall.clientWidth / probe.getBoundingClientRect().width));
    cells = Array.from({ length: cols * 3 }, () => { const c = document.createElement('i'); c.textContent = any(); return c; });
    wall.replaceChildren(...cells);
    if (state !== 'locked') write(state === 'open' ? 'ACCESS GRANTED' : 'ACCESS DENIED');
  };
  const stir = n => { for (; n > 0; n--) { const c = cells[Math.random() * cells.length | 0]; if (c && !c.dataset.on) c.textContent = any(); } };
  const clear = () => cells.forEach(c => { delete c.dataset.on; });
  // Letters settle into the middle row, left to right.
  const write = text => {
    clear(); const from = cols + Math.floor((cols - text.length) / 2);
    [...text].forEach((ch, i) => setTimeout(() => { const c = cells[from + i]; if (c && state !== 'locked') { c.textContent = ch === ' ' ? '\u00a0' : ch; c.dataset.on = '1'; } }, still.matches ? 0 : i * 45));
  };
  const set = (next, text) => { state = next; vault.dataset.state = next; if (text) say.textContent = text; };
  const idle = () => { if (!page.hidden && !still.matches) stir(state === 'checking' ? 60 : 3); };

  const unlock = async password => {
    const c = crypto.subtle, base = await c.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    const key = await c.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: bytes(box.salt), iterations: box.rounds }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    return new TextDecoder().decode(await c.decrypt({ name: 'AES-GCM', iv: bytes(box.iv) }, key, bytes(box.data)));
  };

  const lock = () => { page.querySelector('.open')?.remove(); form.hidden = false; input.value = ''; clear(); set('locked', 'Locked'); };
  input.addEventListener('input', () => { if (state === 'denied') { clear(); set('locked', 'Locked'); } if (!still.matches) stir(28); });
  form.addEventListener('submit', async e => {
    e.preventDefault();
    if (!input.value || state === 'checking') { input.focus(); return; }
    clear(); set('checking', 'Checking');
    const [link] = await Promise.all([unlock(input.value).catch(() => null), new Promise(r => setTimeout(r, still.matches ? 0 : 1100))]);
    if (page.hidden) return lock();
    if (!link || !/^https:\/\/([a-z]+\.)?proton\.me\//.test(link)) {
      // Browsers only allow decryption over https. Say so when there is a real link behind the lock.
      set('denied', box.data && !globalThis.crypto?.subtle ? 'Access denied. This only opens over https.' : 'Access denied'); write('ACCESS DENIED'); input.select();
      if (!still.matches) vault.animate({ transform: ['none', 'translateX(-9px)', 'translateX(8px)', 'translateX(-5px)', 'translateX(3px)', 'none'] }, 380);
      return;
    }
    set('open', 'Access granted'); write('ACCESS GRANTED'); form.hidden = true;
    const a = document.createElement('a'); a.className = 'open'; a.href = link; a.target = '_blank'; a.rel = 'noopener noreferrer'; a.textContent = 'Open resume';
    form.after(a); a.focus();
  });
  // Set up when the page shows, and lock again when it is left.
  new MutationObserver(() => { clearInterval(id); lock(); if (!page.hidden) { build(); id = setInterval(idle, 70); } }).observe(page, { attributeFilter: ['hidden'] });
  addEventListener('resize', () => { if (!page.hidden) build(); });
  // On the real site the page is already showing, and is locked again when the visitor leaves.
  if (!page.hidden) document.fonts.ready.then(() => { build(); id = setInterval(idle, 70); });
  addEventListener('pagehide', lock);
}
