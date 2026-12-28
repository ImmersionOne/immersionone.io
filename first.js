// Holds the page back for a moment so the first animation doesn't flash. It always lets go, even if something fails.
if (!matchMedia('(prefers-reduced-motion: reduce)').matches) {
  document.documentElement.classList.add('wait');
  setTimeout(() => document.documentElement.classList.remove('wait'), 1500);
}
