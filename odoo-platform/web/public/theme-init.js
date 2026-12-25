/* Persist theme & RTL locale strictly before first paint (zero FOUC, strict CSP script-src 'self') */
(function () {
  try {
    var savedTheme = window.localStorage.getItem('polo-theme');
    var theme =
      savedTheme === 'dark' || savedTheme === 'light'
        ? savedTheme
        : window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
          ? 'dark'
          : 'light';
    document.documentElement.setAttribute('data-theme', theme);
    var savedLocale = window.localStorage.getItem('polo-locale') || 'en';
    var allowed = ['en', 'fr', 'es', 'de', 'pt', 'it', 'ar'];
    var locale = allowed.indexOf(savedLocale) >= 0 ? savedLocale : 'en';
    document.documentElement.setAttribute('lang', locale);
    document.documentElement.setAttribute('dir', locale === 'ar' ? 'rtl' : 'ltr');
  } catch (_e) {
    document.documentElement.setAttribute('data-theme', 'light');
  }
})();
