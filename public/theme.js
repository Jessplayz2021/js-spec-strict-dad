// Light or dark, before the page is drawn, so it never flashes the wrong one. Until Jess picks one it
// follows the computer. The pick is kept in this browser only, and it's the only thing the page keeps.
(() => {
  const KEY = 'strict-dad-theme';
  const system = window.matchMedia('(prefers-color-scheme: dark)');
  const saved = () => { try { return localStorage.getItem(KEY); } catch { return null; } };
  const wanted = () => { const s = saved(); return s === 'light' || s === 'dark' ? s : system.matches ? 'dark' : 'light'; };
  const show = (theme) => {
    document.documentElement.dataset.theme = theme;
    const b = document.getElementById('theme');
    if (b) b.textContent = theme === 'dark' ? 'Light mode' : 'Dark mode'; // what pressing it gives you
  };
  show(wanted());
  system.addEventListener('change', () => show(wanted()));
  window.addEventListener('storage', () => show(wanted())); // picked in another tab
  document.addEventListener('DOMContentLoaded', () => {
    show(document.documentElement.dataset.theme);
    document.getElementById('theme')?.addEventListener('click', () => {
      const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem(KEY, next); } catch { /* a private window: it still changes, it just won't be remembered */ }
      show(next);
    });
  });
})();
