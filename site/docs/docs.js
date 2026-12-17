(() => {
  const sidebar = document.getElementById('docs-sidebar');
  const toggleBtn = document.getElementById('drawer-toggle');
  const backdrop = document.getElementById('sidebar-backdrop');

  function setDrawerOpen(open) {
    if (!sidebar || !toggleBtn || !backdrop) return;
    sidebar.classList.toggle('is-open', open);
    backdrop.classList.toggle('is-open', open);
    toggleBtn.setAttribute('aria-expanded', String(open));
  }

  if (toggleBtn && sidebar && backdrop) {
    toggleBtn.addEventListener('click', () => {
      const next = !sidebar.classList.contains('is-open');
      setDrawerOpen(next);
    });

    backdrop.addEventListener('click', () => setDrawerOpen(false));

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && sidebar.classList.contains('is-open')) {
        setDrawerOpen(false);
        toggleBtn.focus();
      }
    });

    sidebar.querySelectorAll('a').forEach((link) => {
      link.addEventListener('click', () => {
        if (window.innerWidth <= 959) {
          setDrawerOpen(false);
        }
      });
    });
  }

  // Copy buttons
  document.querySelectorAll('.copy-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const block = btn.closest('.code-block');
      const codeEl = block ? block.querySelector('pre code') : null;
      const text = codeEl ? codeEl.textContent || '' : '';
      if (!text) return;

      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = 'Copied';
        btn.classList.add('is-copied');
        window.setTimeout(() => {
          btn.textContent = 'Copy';
          btn.classList.remove('is-copied');
        }, 1600);
      } catch {
        btn.textContent = 'Copy manually';
      }
    });
  });

  // Scrollspy for sidebar navigation
  const tocLinks = Array.from(document.querySelectorAll('.sidebar-link'));
  const targets = tocLinks
    .map((link) => {
      const id = (link.getAttribute('href') || '').replace(/^#/, '');
      return id ? { link, el: document.getElementById(id) } : null;
    })
    .filter((entry) => entry && entry.el);

  if ('IntersectionObserver' in window && targets.length > 0) {
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((entry) => entry.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible.length > 0) {
          const activeId = visible[0].target.id;
          tocLinks.forEach((l) => {
            l.classList.toggle('is-active', l.getAttribute('href') === `#${activeId}`);
          });
        }
      },
      { rootMargin: '-84px 0px -65% 0px', threshold: 0.01 }
    );
    targets.forEach((t) => observer.observe(t.el));
  }

  // Rules catalog filter
  const filterBtns = Array.from(document.querySelectorAll('.filter-btn'));
  const searchInput = document.getElementById('rule-search');
  const ruleRows = Array.from(document.querySelectorAll('#rules-table-body tr'));
  const visibleCount = document.getElementById('rules-visible-count');
  let activePack = 'all';

  function applyRuleFilters() {
    const q = (searchInput && searchInput.value ? searchInput.value : '').trim().toLowerCase();
    let shown = 0;

    ruleRows.forEach((row) => {
      const pack = row.dataset.pack || '';
      const text = (row.textContent || '').toLowerCase();
      const matchPack = activePack === 'all' || pack === activePack;
      const matchQuery = !q || text.includes(q);
      const show = matchPack && matchQuery;
      row.hidden = !show;
      if (show) shown += 1;
    });

    if (visibleCount) {
      visibleCount.textContent = `Showing ${shown} of ${ruleRows.length} rules`;
    }
  }

  filterBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      activePack = btn.dataset.packFilter || 'all';
      filterBtns.forEach((b) => b.classList.toggle('is-active', b === btn));
      applyRuleFilters();
    });
  });

  if (searchInput) {
    searchInput.addEventListener('input', applyRuleFilters);
  }
})();
