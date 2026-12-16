// Vein landing page interactive controller (no external runtime deps)

const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
const liveRegion = document.getElementById('sr-status');

function announce(message) {
  if (!liveRegion) return;
  liveRegion.textContent = '';
  requestAnimationFrame(() => {
    liveRegion.textContent = message;
  });
}

// 1. Hero Video Player (icon-only Pause/Play toggle + 3 chapter bookmarks)
const videoEl = document.getElementById('vein-demo-video');
const videoToggleBtn = document.getElementById('video-toggle');
const iconPause = document.getElementById('icon-pause');
const iconPlay = document.getElementById('icon-play');
const chapterButtons = Array.from(document.querySelectorAll('[data-chapter-time]'));

function syncToggleVisual(isPlaying) {
  if (!videoToggleBtn) return;
  const label = isPlaying ? 'Pause preview' : 'Play preview';
  videoToggleBtn.setAttribute('aria-label', label);
  videoToggleBtn.setAttribute('title', label);
  if (iconPause) iconPause.style.display = isPlaying ? 'block' : 'none';
  if (iconPlay) iconPlay.style.display = isPlaying ? 'none' : 'block';
}

function updateActiveChapter(currentTime) {
  if (!chapterButtons.length) return;
  let activeBtn = chapterButtons[0];
  for (const btn of chapterButtons) {
    const start = Number(btn.dataset.chapterTime || 0);
    if (currentTime + 0.15 >= start) {
      activeBtn = btn;
    }
  }
  for (const btn of chapterButtons) {
    btn.dataset.active = btn === activeBtn ? 'true' : 'false';
  }
}

if (videoEl instanceof HTMLVideoElement) {
  const startPlayback = () => {
    if (prefersReducedMotion.matches) {
      videoEl.pause();
      syncToggleVisual(false);
      return;
    }
    const playPromise = videoEl.play();
    if (playPromise && typeof playPromise.then === 'function') {
      playPromise
        .then(() => syncToggleVisual(true))
        .catch(() => syncToggleVisual(false));
    } else {
      syncToggleVisual(!videoEl.paused);
    }
  };

  if (videoToggleBtn) {
    videoToggleBtn.addEventListener('click', () => {
      if (videoEl.paused) {
        const p = videoEl.play();
        if (p && typeof p.then === 'function') {
          p.then(() => syncToggleVisual(true)).catch(() => syncToggleVisual(false));
        } else {
          syncToggleVisual(true);
        }
        announce('Demo preview playing.');
      } else {
        videoEl.pause();
        syncToggleVisual(false);
        announce('Demo preview paused.');
      }
    });
  }

  for (const btn of chapterButtons) {
    btn.addEventListener('click', () => {
      const targetTime = Number(btn.dataset.chapterTime || 0);
      videoEl.currentTime = targetTime;
      updateActiveChapter(targetTime);
      if (videoEl.paused) {
        const p = videoEl.play();
        if (p && typeof p.then === 'function') {
          p.then(() => syncToggleVisual(true)).catch(() => syncToggleVisual(false));
        }
      }
      announce(`Jumped preview to ${btn.textContent.trim()}.`);
    });
  }

  videoEl.addEventListener('timeupdate', () => updateActiveChapter(videoEl.currentTime));
  videoEl.addEventListener('play', () => syncToggleVisual(true));
  videoEl.addEventListener('pause', () => syncToggleVisual(false));

  prefersReducedMotion.addEventListener('change', (ev) => {
    if (ev.matches) {
      videoEl.pause();
      syncToggleVisual(false);
    }
  });

  startPlayback();
}

// 2. WAI-ARIA Tablist Helper
function initTabGroup(tablistSelector, onSelect) {
  const tablist = document.querySelector(tablistSelector);
  if (!tablist) return;
  const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
  if (!tabs.length) return;

  function activateTab(nextTab, moveFocus = false) {
    for (const tab of tabs) {
      const selected = tab === nextTab;
      tab.setAttribute('aria-selected', selected ? 'true' : 'false');
      tab.setAttribute('tabindex', selected ? '0' : '-1');
      const panelId = tab.getAttribute('aria-controls');
      if (panelId) {
        const panel = document.getElementById(panelId);
        if (panel) panel.hidden = !selected;
      }
    }
    if (moveFocus) nextTab.focus();
    if (typeof onSelect === 'function') onSelect(nextTab);
  }

  for (let i = 0; i < tabs.length; i++) {
    const tab = tabs[i];
    tab.addEventListener('click', () => activateTab(tab, false));
    tab.addEventListener('keydown', (e) => {
      const vertical = tablist.getAttribute('aria-orientation') === 'vertical';
      const prevKey = vertical ? 'ArrowUp' : 'ArrowLeft';
      const nextKey = vertical ? 'ArrowDown' : 'ArrowRight';
      let targetIdx = null;
      if (e.key === nextKey) targetIdx = (i + 1) % tabs.length;
      else if (e.key === prevKey) targetIdx = (i - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') targetIdx = 0;
      else if (e.key === 'End') targetIdx = tabs.length - 1;

      if (targetIdx !== null) {
        e.preventDefault();
        activateTab(tabs[targetIdx], true);
      }
    });
  }
}

// 3. Section 4 Editorial Screenshot Switcher
const showcaseImg = document.getElementById('showcase-shot-img');
const showcaseLead = document.getElementById('showcase-lead');

initTabGroup('[data-tablist="capabilities"]', (tab) => {
  if (!showcaseImg || !showcaseLead) return;
  const src = tab.dataset.shotSrc;
  const alt = tab.dataset.shotAlt;
  const desc = tab.dataset.shotCaption;
  if (src) showcaseImg.src = src;
  if (alt) showcaseImg.alt = alt;
  if (desc) showcaseLead.textContent = desc;
});

// 4. Section 5 Curated 47 Rules Explorer (flagship rows + disclosure for remaining rules)
const RULE_PACKS = {
  security: {
    label: 'Security',
    flagship: [
      {
        title: 'Client field leak',
        desc: 'Flags responses exposing internal password hashes, tokens, or unrequested sensitive attributes.',
        id: 'client-field-leak',
        std: 'OWASP API3 / CWE-200',
        sev: 'Critical',
        cls: 'sev-critical'
      },
      {
        title: 'Mass assignment candidate',
        desc: 'Detects request payload fields forwarded directly into SQL INSERT or UPDATE columns without allowlisting.',
        id: 'mass-assignment-candidate',
        std: 'OWASP API3 / CWE-915',
        sev: 'Critical',
        cls: 'sev-critical'
      },
      {
        title: 'Unparameterized SQL predicate',
        desc: 'Catches string-interpolated WHERE literals executed on PostgreSQL instead of bound query parameters.',
        id: 'unparameterized-sql',
        std: 'OWASP API8 / CWE-89',
        sev: 'High',
        cls: 'sev-high'
      },
      {
        title: 'Tenant filter missing',
        desc: 'Highlights queries on multi-tenant tables executing without a scoped organization or user predicate.',
        id: 'tenant-filter-missing',
        std: 'OWASP API1 / CWE-639',
        sev: 'High',
        cls: 'sev-high'
      }
    ],
    rest: [
      { id: 'unauthenticated-admin-route', sev: 'Critical', cls: 'sev-critical' },
      { id: 'unauthenticated-mutation', sev: 'High', cls: 'sev-high' },
      { id: 'sensitive-leak', sev: 'High', cls: 'sev-high' },
      { id: 'db-error-leak-in-response', sev: 'High', cls: 'sev-high' },
      { id: 'cors-wildcard-misconfig', sev: 'High', cls: 'sev-high' },
      { id: 'insecure-cookie-flags', sev: 'High', cls: 'sev-high' },
      { id: 'mutation-on-get', sev: 'High', cls: 'sev-high' },
      { id: 'response-status-body-mismatch', sev: 'High', cls: 'sev-high' },
      { id: 'missing-rate-limit-auth', sev: 'High', cls: 'sev-high' },
      { id: 'missing-cache-control-sensitive', sev: 'High', cls: 'sev-high' },
      { id: 'missing-security-headers', sev: 'High', cls: 'sev-high' }
    ]
  },
  integrity: {
    label: 'Integrity',
    flagship: [
      {
        title: 'Unbounded mass write',
        desc: 'Catches UPDATE or DELETE mutations executing against tables without any constraining WHERE clause.',
        id: 'mass-write',
        std: 'PG Safety / CWE-89',
        sev: 'Critical',
        cls: 'sev-critical'
      },
      {
        title: 'Side-effect committed before 5xx',
        desc: 'Flags requests that commit database writes and then fail with an unhandled 5xx HTTP response.',
        id: 'side-effect-then-fail',
        std: 'ACID / Reliability',
        sev: 'Critical',
        cls: 'sev-critical'
      },
      {
        title: 'Swallowed SQL error',
        desc: 'Detects PostgreSQL errors followed by HTTP 200 success responses that mask failed persistence.',
        id: 'swallowed-error',
        std: 'A10:2025 / CWE-390',
        sev: 'Critical',
        cls: 'sev-critical'
      },
      {
        title: 'Cross-connection transaction split',
        desc: 'Catches multi-query mutations spread across separate pool connections without an atomic transaction.',
        id: 'cross-connection-tx-split',
        std: 'PG MVCC / CWE-362',
        sev: 'High',
        cls: 'sev-high'
      }
    ],
    rest: [
      { id: 'cached-5xx-on-idempotent-retry', sev: 'Critical', cls: 'sev-critical' },
      { id: 'write-without-tx', sev: 'High', cls: 'sev-high' },
      { id: 'double-submit', sev: 'High', cls: 'sev-high' },
      { id: 'tx-left-open', sev: 'High', cls: 'sev-high' },
      { id: 'runtime-ddl', sev: 'High', cls: 'sev-high' },
      { id: 'idle-in-transaction-gap', sev: 'High', cls: 'sev-high' },
      { id: 'connection-fanout-per-request', sev: 'High', cls: 'sev-high' },
      { id: 'missing-idempotency-key', sev: 'High', cls: 'sev-high' },
      { id: 'sync-heavy-webhook-handler', sev: 'High', cls: 'sev-high' },
      { id: 'rollback-storm', sev: 'High', cls: 'sev-high' },
      { id: 'select-for-update-contention', sev: 'High', cls: 'sev-high' }
    ]
  },
  performance: {
    label: 'PG & ORM',
    flagship: [
      {
        title: 'N+1 query burst',
        desc: 'Detects repeated identical SQL fingerprints inside one HTTP request when a join or IN batch belongs instead.',
        id: 'n-plus-one',
        std: 'ORM N+1 / PG',
        sev: 'Perf',
        cls: 'sev-perf'
      },
      {
        title: 'Leading-wildcard LIKE scan',
        desc: 'Flags LIKE/ILIKE predicates starting with % that bypass B-tree indexes on large catalog tables.',
        id: 'leading-wildcard-like',
        std: 'Indexability / PG',
        sev: 'Perf',
        cls: 'sev-perf'
      },
      {
        title: 'Unbounded table select',
        desc: 'Catches SELECT queries returning rows without LIMIT constraints or pagination bounds.',
        id: 'unbounded-select',
        std: 'OWASP API4 / PG',
        sev: 'Perf',
        cls: 'sev-perf'
      },
      {
        title: 'Deep OFFSET pagination',
        desc: 'Flags high OFFSET scans where keyset cursor pagination avoids linear row-discard latency.',
        id: 'deep-offset-pagination',
        std: 'Keyset Pagination',
        sev: 'Perf',
        cls: 'sev-perf'
      }
    ],
    rest: [
      { id: 'duplicate-fetch', sev: 'Perf', cls: 'sev-perf' },
      { id: 'slow-db', sev: 'Perf', cls: 'sev-perf' },
      { id: 'app-overhead', sev: 'Perf', cls: 'sev-perf' },
      { id: 'chatty-endpoint', sev: 'Perf', cls: 'sev-perf' },
      { id: 'large-in-clause-params', sev: 'Perf', cls: 'sev-perf' },
      { id: 'select-star', sev: 'Perf', cls: 'sev-perf' },
      { id: 'unindexed-jsonb-filter', sev: 'Perf', cls: 'sev-perf' }
    ]
  },
  hygiene: {
    label: 'Hygiene',
    flagship: [
      {
        title: 'Oversized response payload bloat',
        desc: 'Flags JSON payloads returning wide column sets or excessive kilobytes relative to client usage.',
        id: 'payload-bloat',
        std: 'OWASP API4 / Hygiene',
        sev: 'Perf',
        cls: 'sev-perf'
      },
      {
        title: 'Empty transaction round-trip',
        desc: 'Catches BEGIN / COMMIT pairs with zero SQL writes inside, wasting pool connections and locks.',
        id: 'empty-transaction-noop',
        std: 'Tx Hygiene',
        sev: 'Perf',
        cls: 'sev-perf'
      },
      {
        title: 'Oversized request body',
        desc: 'Highlights HTTP endpoints accepting multi-megabyte JSON bodies without server-side bounds.',
        id: 'oversized-request-body',
        std: 'CWE-770',
        sev: 'Perf',
        cls: 'sev-perf'
      }
    ],
    rest: []
  },
  ai_agentic: {
    label: 'AI Agentic',
    flagship: [
      {
        title: 'Excessive agency unscoped write',
        desc: 'Detects autonomous tool routes executing broad database mutations without tenant or record scoping.',
        id: 'excessive-agency-unscoped-write',
        std: 'OWASP LLM06:2025',
        sev: 'Critical',
        cls: 'sev-critical'
      },
      {
        title: 'Agent PII context exfiltration',
        desc: 'Flags responses leaking personal email, credential, or token fields into agent prompt context.',
        id: 'agent-pii-context-exfiltration',
        std: 'OWASP LLM02 / CWE-200',
        sev: 'Critical',
        cls: 'sev-critical'
      },
      {
        title: 'AI-generated raw SQL risk',
        desc: 'Catches dynamic or DDL SQL generated via LLM tool routes passing unvalidated query structures.',
        id: 'ai-generated-raw-sql-risk',
        std: 'OWASP LLM05 / CWE-89',
        sev: 'Critical',
        cls: 'sev-critical'
      }
    ],
    rest: []
  }
};

const flagshipListEl = document.getElementById('rule-flagship-list');
const moreRulesBox = document.getElementById('more-rules-box');
const moreRulesSummary = document.getElementById('more-rules-summary');
const moreRulesGrid = document.getElementById('more-rules-grid');

function renderRulePack(packKey) {
  const pack = RULE_PACKS[packKey] || RULE_PACKS.security;
  if (flagshipListEl) {
    const frag = document.createDocumentFragment();
    for (const item of pack.flagship) {
      const li = document.createElement('li');
      li.className = 'flagship-row';

      const top = document.createElement('div');
      top.className = 'flagship-top';

      const title = document.createElement('span');
      title.className = 'flagship-name';
      title.textContent = item.title;

      const sev = document.createElement('span');
      sev.className = `flagship-sev ${item.cls}`;
      sev.textContent = item.sev;

      top.append(title, sev);

      const desc = document.createElement('p');
      desc.className = 'flagship-desc';
      desc.textContent = item.desc;

      const meta = document.createElement('div');
      meta.className = 'flagship-meta';

      const idEl = document.createElement('span');
      idEl.className = 'flagship-id';
      idEl.textContent = item.id;

      const stdEl = document.createElement('span');
      stdEl.textContent = item.std;

      meta.append(idEl, stdEl);
      li.append(top, desc, meta);
      frag.appendChild(li);
    }
    flagshipListEl.replaceChildren(frag);
  }

  if (moreRulesBox && moreRulesSummary && moreRulesGrid) {
    const total = pack.flagship.length + pack.rest.length;
    if (pack.rest.length === 0) {
      moreRulesBox.hidden = true;
      moreRulesBox.open = false;
      moreRulesGrid.replaceChildren();
    } else {
      moreRulesBox.hidden = false;
      moreRulesBox.open = false;
      moreRulesSummary.textContent = `View remaining ${pack.rest.length} rules in ${pack.label} (${total} total)`;
      const restFrag = document.createDocumentFragment();
      for (const item of pack.rest) {
        const li = document.createElement('li');
        li.className = 'more-rule-item';

        const idSpan = document.createElement('span');
        idSpan.className = 'more-rule-id';
        idSpan.textContent = item.id;

        const sevSpan = document.createElement('span');
        sevSpan.className = `flagship-sev ${item.cls}`;
        sevSpan.textContent = item.sev;

        li.append(idSpan, sevSpan);
        restFrag.appendChild(li);
      }
      moreRulesGrid.replaceChildren(restFrag);
    }
  }
}

initTabGroup('[data-tablist="rule-packs"]', (tab) => {
  renderRulePack(tab.dataset.pack || 'security');
});

initTabGroup('[data-tablist="cli-workflows"]');
initTabGroup('[data-tablist="install-methods"]');

// 5. Copy-to-Clipboard Controls
const copyButtons = Array.from(document.querySelectorAll('[data-copy-text]'));

for (const btn of copyButtons) {
  btn.addEventListener('click', async () => {
    const text = btn.dataset.copyText || '';
    if (!text) return;
    const defaultLabel = btn.dataset.copyLabel || 'Copy';
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      document.execCommand('copy');
      area.remove();
    }
    btn.dataset.copied = 'true';
    btn.textContent = 'Copied';
    announce(`Copied command: ${text}`);
    setTimeout(() => {
      btn.dataset.copied = 'false';
      btn.textContent = defaultLabel;
    }, 1800);
  });
}
