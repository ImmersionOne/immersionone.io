document.querySelectorAll('.pre').forEach(box => {
  if (!navigator.clipboard) return;
  const b = document.createElement('button');
  b.type = 'button';
  b.textContent = 'Copy';
  b.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(box.querySelector('code').textContent); b.textContent = 'Copied'; }
    catch { b.textContent = 'Copy failed'; }
    setTimeout(() => { b.textContent = 'Copy'; }, 1600);
  });
  box.append(b);
});
