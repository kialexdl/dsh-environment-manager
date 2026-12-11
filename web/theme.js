// Same-origin iframe. Read the scheme resolved by DSH before the first stylesheet paints.
(() => {
  const root = document.documentElement;
  let host;
  try { if (window.parent !== window) host = window.parent.document; } catch { /* Standalone palette. */ }
  const tokens = [
    '--dsw-alias-bg-base', '--dsw-alias-bg-layer-1', '--dsw-alias-bg-layer-2', '--dsw-alias-bg-layer-3',
    '--dsw-alias-bg-module-platform', '--dsw-specific-sidebar-fill',
    '--dsw-alias-label-primary', '--dsw-alias-label-secondary', '--dsw-alias-label-tertiary', '--dsw-alias-label-caption',
    '--dsw-alias-border-l1', '--dsw-alias-border-l2', '--dsw-alias-border-l3', '--dsw-alias-border-l4',
    '--dsw-alias-brand-primary', '--dsw-alias-label-primary-foreground',
    '--dsw-alias-link', '--dsw-alias-state-business-primary', '--dsw-alias-state-business-tertiary',
    '--dsw-alias-state-success-primary', '--dsw-alias-state-warn-primary', '--dsw-alias-state-error-primary',
    '--dsw-alias-interactive-bg-hover', '--dsw-alias-interactive-bg-hover-solid', '--dsw-alias-interactive-bg-active',
    '--dsw-alias-toast-bg', '--dsw-alias-toast-label'
  ];
  const storageKey = 'dsh-env-console-theme';

  function applyScheme(scheme, atomic = false) {
    if (scheme !== 'light' && scheme !== 'dark') scheme = 'dark';
    if (root.dataset.theme === scheme) return;
    if (atomic && root.classList) root.classList.add('theme-switching');
    root.dataset.theme = scheme;
    if (atomic && root.classList) {
      void root.offsetHeight;
      root.classList.remove('theme-switching');
    }
    root.dispatchEvent(new Event('dsh-console-theme'));
  }

  function clearHostTokens() {
    for (const name of tokens) root.style.removeProperty(name);
  }

  function sync() {
    if (!host) {
      let saved = '';
      try { saved = window.localStorage?.getItem(storageKey) || ''; } catch { /* ignore */ }
      applyScheme(saved === 'light' ? 'light' : 'dark', false);
      return;
    }
    const presented = host.documentElement.style.colorScheme;
    const source = host.documentElement.getAttribute('data-ds-theme-source');
    let scheme = 'dark';
    if (presented === 'light' || presented === 'dark') scheme = presented;
    else if (source === 'light' && !host.body?.hasAttribute('data-ds-dark-theme')) scheme = 'light';
    const styles = host.body && host.defaultView.getComputedStyle(host.body);
    for (const name of tokens) {
      const value = styles?.getPropertyValue(name).trim();
      if (value) root.style.setProperty(name, value);
      else root.style.removeProperty(name);
    }
    applyScheme(scheme, true);
  }

  window.__dshEnvTheme = {
    embedded: !!host,
    current: () => root.dataset.theme || 'dark',
    set(next) {
      const target = next === 'light' ? 'light' : 'dark';
      if (host) clearHostTokens();
      try { if (!host) window.localStorage?.setItem(storageKey, target); } catch { /* ignore */ }
      applyScheme(target, true);
      return target;
    },
    toggle() {
      return this.set(this.current() === 'dark' ? 'light' : 'dark');
    }
  };

  if (!host) { sync(); return; }
  const observer = new MutationObserver(sync);
  function observe() {
    observer.observe(host.documentElement, {attributes: true, attributeFilter: ['style', 'data-ds-theme-source']});
    if (host.body) observer.observe(host.body, {attributes: true, attributeFilter: ['style', 'data-ds-dark-theme']});
    sync();
  }
  observe();
  window.addEventListener('pagehide', () => observer.disconnect());
  window.addEventListener('pageshow', observe);
})();
