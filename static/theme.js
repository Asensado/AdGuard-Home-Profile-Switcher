'use strict';
(() => {
  let saved = null;
  try {saved = localStorage.getItem('dns-theme');} catch (_) {}
  const preference = window.matchMedia('(prefers-color-scheme: dark)');
  let theme = saved === 'dark' || saved === 'light' ? saved : preference.matches ? 'dark' : 'light';
  const button = document.getElementById('themeToggle');
  function render() {
    document.documentElement.setAttribute('data-theme',theme);
    button.textContent = theme === 'dark' ? 'Light mode' : 'Dark mode';
    button.setAttribute('aria-pressed',String(theme === 'dark'));
  }
  button.addEventListener('click',() => {
    theme = theme === 'dark' ? 'light' : 'dark';saved = theme;
    try {localStorage.setItem('dns-theme',theme);} catch (_) {}
    render();
  });
  preference.addEventListener('change',event => {if (saved !== 'dark' && saved !== 'light') {theme = event.matches ? 'dark' : 'light';render();}});
  render();
})();
