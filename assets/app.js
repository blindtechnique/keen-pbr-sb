// keen-pbr-sb — сайт проекта
(() => {
  'use strict';

  /* ── тема ─────────────────────────────────────── */
  const html = document.documentElement;
  let saved;
  try { saved = localStorage.getItem('kpbr-theme'); } catch { /* Хранилище может быть отключено. */ }
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  html.dataset.theme = saved || (prefersDark ? 'dark' : 'light');

  document.getElementById('theme').addEventListener('click', () => {
    html.dataset.theme = html.dataset.theme === 'dark' ? 'light' : 'dark';
    try { localStorage.setItem('kpbr-theme', html.dataset.theme); } catch { /* Только для этой страницы. */ }
  });

  /* ── мобильное меню ───────────────────────────── */
  const burger = document.getElementById('burger');
  const nav = document.getElementById('nav');
  burger.addEventListener('click', () => {
    const open = nav.classList.toggle('open');
    burger.setAttribute('aria-expanded', String(open));
  });
  nav.addEventListener('click', (e) => {
    if (e.target.tagName === 'A') {
      nav.classList.remove('open');
      burger.setAttribute('aria-expanded', 'false');
    }
  });

  /* ── вкладки галереи ──────────────────────────── */
  const tabs = [...document.querySelectorAll('.tab')];
  function show(id) {
    for (const tab of tabs) {
      const selected = tab.dataset.p === id;
      tab.setAttribute('aria-selected', String(selected));
      tab.tabIndex = selected ? 0 : -1;
      document.getElementById(tab.dataset.p).hidden = !selected;
    }
  }

  function followLink() {
    const id = location.hash.slice(1);
    const target = document.getElementById(id);
    if (target?.tagName === 'DETAILS') target.open = true;
    if (!tabs.some(t => t.dataset.p === id)) return;
    show(id);
    document.getElementById('shots').scrollIntoView({block: 'start'});
  }

  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => {
      show(tab.dataset.p);
      history.replaceState(null, '', '#' + tab.dataset.p);
    });
    tab.addEventListener('keydown', e => {
      const next = {
        ArrowRight: (i + 1) % tabs.length, ArrowLeft: (i + tabs.length - 1) % tabs.length,
        Home: 0, End: tabs.length - 1
      }[e.key];
      if (!Number.isInteger(next)) return;
      e.preventDefault();
      tabs[next].focus();
      tabs[next].click();
    });
  });
  if (tabs.length) {
    show(tabs[0].dataset.p);
    tabs[0].parentElement.hidden = false;
  }
  followLink();
  window.addEventListener('hashchange', followLink);

  /* ── лайтбокс ─────────────────────────────────── */
  const lb = document.getElementById('lb');
  const lbimg = document.getElementById('lbimg');
  const full = document.getElementById('lb-full');
  if (lb?.showModal) {
    document.querySelectorAll('.zoom').forEach(link => {
      link.addEventListener('click', e => {
        if (e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
        e.preventDefault();
        full.href = link.href;
        lbimg.src = link.href;
        lbimg.alt = link.querySelector('img').alt;
        lb.showModal();
        document.body.style.overflow = 'hidden';
      });
    });
    lb.addEventListener('click', e => {
      if (e.target !== full) lb.close();
    });
    lb.addEventListener('close', () => {
      lbimg.removeAttribute('src');
      full.removeAttribute('href');
      document.body.style.overflow = '';
    });
  }

  /* ── копирование команды ──────────────────────── */
  document.querySelectorAll('[data-copy-target], [data-cmd]').forEach((copy) => {
    copy.setAttribute('aria-live', 'polite');
    copy.addEventListener('click', async () => {
      const source = document.getElementById(copy.dataset.copyTarget);
      const text = source?.textContent ?? copy.dataset.cmd;
      if (!text || copy.disabled) return;
      const was = copy.textContent;
      copy.disabled = true;
      let copied = false;
      try {
        await navigator.clipboard.writeText(text);
        copied = true;
      } catch {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try {
          copied = document.execCommand('copy');
        } catch {
          copied = false;
        } finally {
          ta.remove();
        }
      }
      copy.textContent = copied ? 'Скопировано' : 'Выделите команду вручную';
      setTimeout(() => {
        copy.textContent = was;
        copy.disabled = false;
      }, 1800);
    });
  });

})();
