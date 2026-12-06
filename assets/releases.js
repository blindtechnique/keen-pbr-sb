// Статическая сводка остаётся доступной без JS, при лимите API и при ошибке сети.
(() => {
  'use strict';

  const repo = 'blindtechnique/keen-pbr-sb';
  const github = 'https://github.com/' + repo;
  const notes = document.getElementById('release-notes');

  // Берём только список из раздела, который создаёт Release Keenetic IPK.
  // Не подмешиваем инструкции, историю других версий и служебный блок сборки.
  function changes(body) {
    const items = [];
    let inside = false;
    for (const line of body.split(/\r?\n/)) {
      if (!inside) {
        inside = /^#{1,6}\s+Изменения этой версии\s*$/i.test(line);
        continue;
      }
      if (/^\s*(?:#{1,6}\s|---+\s*$)/.test(line)) break;
      const item = line.match(/^[-*+]\s+(.+)/);
      if (item) items.push(item[1].trim());
      else if (items.length && /^\s+\S/.test(line)) items[items.length - 1] += ' ' + line.trim();
      else if (line.trim()) break;
    }
    return [...new Set(items.filter(Boolean))];
  }

  // Описание релиза — внешний текст. Поддерживаем только код, выделение
  // и ссылки внутрь этого репозитория. HTML не интерпретируем.
  function entry(text) {
    const li = document.createElement('li');
    const tokens = /`([^`]+)`|\*\*([^*]+)\*\*|\[([^\]]+)\]\(([^)]+)\)/g;
    let start = 0;
    for (const m of text.matchAll(tokens)) {
      li.append(text.slice(start, m.index));
      const [, code, bold, label, href] = m;
      if (href && !href.startsWith(github + '/')) {
        li.append(label);
      } else {
        const el = document.createElement(code ? 'code' : bold ? 'strong' : 'a');
        if (href) el.href = href;
        el.textContent = code || bold || label;
        li.append(el);
      }
      start = m.index + m[0].length;
    }
    li.append(text.slice(start));
    return li;
  }

  async function refresh() {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 6000);
    try {
      const response = await fetch('https://api.github.com/repos/' + repo + '/releases/latest', {
        signal: controller.signal, credentials: 'omit', referrerPolicy: 'no-referrer'
      });
      if (!response.ok) return;
      const release = await response.json();
      const tag = release.tag_name;
      if (release.draft !== false || release.prerelease !== false ||
          typeof tag !== 'string' || !/^v\d+\.\d+\.\d+-\d{14}$/.test(tag) ||
          !release.published_at || !Number.isFinite(Date.parse(release.published_at))) return;

      const date = new Date(release.published_at);
      const formatted = date.toLocaleDateString('ru-RU', {
        day: 'numeric', month: 'long', year: 'numeric', timeZone: 'Europe/Moscow'
      });
      const items = changes(typeof release.body === 'string' ? release.body : '').map(entry);
      const link = document.getElementById('release-link');
      const time = document.getElementById('release-date');
      // Меняем номер и список вместе: старые пункты не должны попасть под новый тег.
      notes.replaceChildren(...items);
      notes.hidden = !items.length;
      link.href = github + '/releases/tag/' + tag;
      link.textContent = tag.slice(1);
      time.dateTime = date.toISOString();
      time.textContent = formatted;
      document.getElementById('stable-badge').textContent = 'Stable · ' + tag.slice(1).split('-')[0];
      document.getElementById('release-source').textContent = items.length
        ? 'Источник: описание текущего выпуска Latest на GitHub.'
        : 'Подробности этого выпуска доступны на GitHub по ссылке Latest.';
    } finally {
      clearTimeout(timeout);
    }
  }

  if (notes) refresh().catch(() => { /* Сохраняем статическую сводку с её собственным тегом. */ });
})();
