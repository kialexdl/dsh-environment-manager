// Same-origin iframe. Read the scheme resolved by DSH before the first stylesheet paints.
(() => {
  const root = document.documentElement;
  let host;
  try { if (window.parent !== window) host = window.parent.document; } catch { /* Standalone palette. */ }
  const tokens = ['bg-base', 'bg-layer-1', 'bg-layer-2', 'label-primary', 'label-secondary',
    'border-l2', 'border-l3', 'interactive-bg-hover-solid'];
  function sync() {
    const presented = host?.documentElement.style.colorScheme;
    const source = host?.documentElement.getAttribute('data-ds-theme-source');
    let scheme = 'dark';
    if (presented === 'light' || presented === 'dark') scheme = presented;
    else if (source === 'light' && !host.body?.hasAttribute('data-ds-dark-theme')) scheme = 'light';
    const styles = host?.body && host.defaultView.getComputedStyle(host.body);
    for (const token of tokens) {
      const name = '--dsw-alias-' + token;
      const value = styles?.getPropertyValue(name).trim();
      if (value) root.style.setProperty(name, value);
      else root.style.removeProperty(name);
    }
    if (root.dataset.theme !== scheme) {
      root.dataset.theme = scheme;
      root.dispatchEvent(new Event('dsh-console-theme'));
    }
  }
  if (!host) { sync(); return; }
  const observer = new MutationObserver(sync);
  function observe() {
    observer.observe(host.documentElement, {attributes:true, attributeFilter:['style','data-ds-theme-source']});
    if (host.body) observer.observe(host.body, {attributes:true, attributeFilter:['style','data-ds-dark-theme']});
    sync();
  }
  observe();
  window.addEventListener('pagehide', () => observer.disconnect());
  window.addEventListener('pageshow', observe);
})();
