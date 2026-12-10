(() => {
  const themes = {
    original: ['#050914', 'radial-gradient(circle at top, rgba(110, 201, 255, 0.3), transparent 45%)', 'rgba(18, 26, 52, 0.85)', 'rgba(113, 199, 255, 0.5)', '#78f0ff', '#ffb347'],
    ocean: ['#06131b', 'radial-gradient(circle at top, rgba(45, 212, 191, 0.3), transparent 48%)', 'rgba(8, 38, 49, 0.88)', 'rgba(45, 212, 191, 0.55)', '#5eead4', '#a3e635'],
    sunset: ['#1a0c1b', 'radial-gradient(circle at top, rgba(251, 113, 133, 0.32), transparent 48%)', 'rgba(53, 22, 47, 0.88)', 'rgba(251, 113, 133, 0.55)', '#fda4af', '#fdba74'],
    winter: ['#071426', 'radial-gradient(circle at top, rgba(147, 197, 253, 0.34), transparent 48%)', 'rgba(16, 35, 62, 0.88)', 'rgba(191, 219, 254, 0.55)', '#bfdbfe', '#67e8f9'],
    holiday: ['#10130c', 'radial-gradient(circle at top, rgba(74, 222, 128, 0.28), transparent 48%)', 'rgba(25, 42, 27, 0.88)', 'rgba(74, 222, 128, 0.5)', '#86efac', '#fca5a5'],
    spring: ['#190f1d', 'radial-gradient(circle at top, rgba(216, 180, 254, 0.3), transparent 48%)', 'rgba(48, 27, 58, 0.88)', 'rgba(216, 180, 254, 0.55)', '#d8b4fe', '#f9a8d4']
  };

  fetch('/api/site-content', { cache: 'no-store' })
    .then(response => response.ok ? response.json() : null)
    .then(data => {
      if (!data) return;
      const root = document.documentElement;
      const colors = themes[data.theme] || themes.original;
      ['--bg-dark', '--bg-glow', '--panel', '--panel-outline', '--accent', '--accent-strong']
        .forEach((name, index) => root.style.setProperty(name, colors[index]));

      const shell = document.querySelector('.app-shell');
      if (shell && data.banner?.trim()) {
        const banner = document.createElement('aside');
        banner.setAttribute('aria-live', 'polite');
        banner.textContent = data.banner;
        Object.assign(banner.style, {
          maxWidth: '1100px', margin: '18px auto', padding: '16px 20px',
          border: `1px solid ${colors[4]}`, borderRadius: '14px',
          background: colors[2], color: '#e0f2fe', fontSize: '1rem', lineHeight: '1.5'
        });
        shell.prepend(banner);
      }

      if (shell && data.seasonalMessage?.trim()) {
        const seasonal = document.createElement('aside');
        seasonal.setAttribute('aria-live', 'polite');
        seasonal.textContent = data.seasonalMessage;
        Object.assign(seasonal.style, {
          maxWidth: '1100px', margin: '18px auto', padding: '14px 20px',
          border: `1px solid ${colors[4]}`, borderRadius: '14px',
          background: colors[2], color: '#f4fbff', textAlign: 'center',
          fontSize: '1.05rem', fontWeight: '700'
        });
        shell.prepend(seasonal);
      }

      if (data.headline) document.getElementById('siteHeadline')?.replaceChildren(document.createTextNode(data.headline));
      if (data.intro) document.getElementById('siteIntro')?.replaceChildren(document.createTextNode(data.intro));
      for (let index = 1; index <= 3; index++) {
        if (data[`project${index}Title`]) document.getElementById(`project${index}Title`)?.replaceChildren(document.createTextNode(data[`project${index}Title`]));
        if (data[`project${index}Description`]) document.getElementById(`project${index}Description`)?.replaceChildren(document.createTextNode(data[`project${index}Description`]));
      }
    })
    .catch(() => {});
})();
