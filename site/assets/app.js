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

// 1. Hero Video Player + Chapter Seeking
const videoEl = document.getElementById('vein-demo-video');
const videoToggleBtn = document.getElementById('video-toggle');
const chapterButtons = Array.from(document.querySelectorAll('[data-chapter-time]'));

function syncToggleLabel(isPlaying) {
  if (!videoToggleBtn) return;
  videoToggleBtn.textContent = isPlaying ? 'Pause preview' : 'Play preview';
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
      syncToggleLabel(false);
      return;
    }
    const playPromise = videoEl.play();
    if (playPromise && typeof playPromise.then === 'function') {
      playPromise
        .then(() => syncToggleLabel(true))
        .catch(() => syncToggleLabel(false));
    } else {
      syncToggleLabel(!videoEl.paused);
    }
  };

  if (videoToggleBtn) {
    videoToggleBtn.addEventListener('click', () => {
      if (videoEl.paused) {
        const p = videoEl.play();
        if (p && typeof p.then === 'function') {
          p.then(() => syncToggleLabel(true)).catch(() => syncToggleLabel(false));
        } else {
          syncToggleLabel(true);
        }
        announce('Demo preview playing.');
      } else {
        videoEl.pause();
        syncToggleLabel(false);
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
          p.then(() => syncToggleLabel(true)).catch(() => syncToggleLabel(false));
        }
      }
      announce(`Jumped preview to ${btn.textContent.trim()}.`);
    });
  }

  videoEl.addEventListener('timeupdate', () => updateActiveChapter(videoEl.currentTime));
  videoEl.addEventListener('play', () => syncToggleLabel(true));
  videoEl.addEventListener('pause', () => syncToggleLabel(false));

  prefersReducedMotion.addEventListener('change', (ev) => {
    if (ev.matches) {
      videoEl.pause();
      syncToggleLabel(false);
    }
  });

  startPlayback();
}

// 2. Generic WAI-ARIA Tablist Helper (Capability Showcase + Rule Packs + Install Tabs)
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

// Capability screenshot swapper
const showcaseImg = document.getElementById('showcase-shot-img');
const showcaseCaption = document.getElementById('showcase-shot-caption');

initTabGroup('[data-tablist="capabilities"]', (tab) => {
  if (!showcaseImg || !showcaseCaption) return;
  const src = tab.dataset.shotSrc;
  const alt = tab.dataset.shotAlt;
  const caption = tab.dataset.shotCaption;
  if (src) showcaseImg.src = src;
  if (alt) showcaseImg.alt = alt;
  if (caption) showcaseCaption.textContent = caption;
});

// Audit packs explorer (47 real Vein rules from crates/vein-core/src/rules/meta.rs)
const RULE_PACKS = {
  security: [
    { id: 'client-field-leak', sev: 'Critical', cls: 'sev-critical', std: 'OWASP API3 / CWE-200' },
    { id: 'mass-assignment-candidate', sev: 'Critical', cls: 'sev-critical', std: 'OWASP API3 / CWE-915' },
    { id: 'unauthenticated-admin-route', sev: 'Critical', cls: 'sev-critical', std: 'OWASP API5 / CWE-306' },
    { id: 'tenant-filter-missing', sev: 'High', cls: 'sev-high', std: 'OWASP API1 / CWE-639' },
    { id: 'unauthenticated-mutation', sev: 'High', cls: 'sev-high', std: 'OWASP API2 / CWE-306' },
    { id: 'sensitive-leak', sev: 'High', cls: 'sev-high', std: 'CWE-200 / CWE-532' },
    { id: 'db-error-leak-in-response', sev: 'High', cls: 'sev-high', std: 'CWE-209' },
    { id: 'unparameterized-sql', sev: 'High', cls: 'sev-high', std: 'OWASP API8 / CWE-89' },
    { id: 'cors-wildcard-misconfig', sev: 'High', cls: 'sev-high', std: 'CWE-942' },
    { id: 'insecure-cookie-flags', sev: 'High', cls: 'sev-high', std: 'CWE-614 / CWE-1004' },
    { id: 'mutation-on-get', sev: 'High', cls: 'sev-high', std: 'RFC 9110 / CWE-352' },
    { id: 'response-status-body-mismatch', sev: 'High', cls: 'sev-high', std: 'CWE-390' },
    { id: 'missing-rate-limit-auth', sev: 'High', cls: 'sev-high', std: 'OWASP API4 / CWE-307' },
    { id: 'missing-cache-control-sensitive', sev: 'High', cls: 'sev-high', std: 'CWE-524 (opt-in)' },
    { id: 'missing-security-headers', sev: 'High', cls: 'sev-high', std: 'CWE-693 (opt-in)' }
  ],
  integrity: [
    { id: 'mass-write', sev: 'Critical', cls: 'sev-critical', std: 'PG Safety / CWE-89' },
    { id: 'side-effect-then-fail', sev: 'Critical', cls: 'sev-critical', std: 'ACID / Reliability' },
    { id: 'swallowed-error', sev: 'Critical', cls: 'sev-critical', std: 'A10:2025 / CWE-390' },
    { id: 'cached-5xx-on-idempotent-retry', sev: 'Critical', cls: 'sev-critical', std: 'Idempotency' },
    { id: 'write-without-tx', sev: 'High', cls: 'sev-high', std: 'ACID / PG MVCC' },
    { id: 'double-submit', sev: 'High', cls: 'sev-high', std: 'Idempotency / CWE-362' },
    { id: 'tx-left-open', sev: 'High', cls: 'sev-high', std: 'PG MVCC / CWE-404' },
    { id: 'runtime-ddl', sev: 'High', cls: 'sev-high', std: 'PG DDL / Schema Safety' },
    { id: 'idle-in-transaction-gap', sev: 'High', cls: 'sev-high', std: 'PG MVCC / CWE-404' },
    { id: 'cross-connection-tx-split', sev: 'High', cls: 'sev-high', std: 'ACID / CWE-362' },
    { id: 'connection-fanout-per-request', sev: 'High', cls: 'sev-high', std: 'PG Pool / CWE-400' },
    { id: 'missing-idempotency-key', sev: 'High', cls: 'sev-high', std: 'Idempotency (opt-in)' },
    { id: 'sync-heavy-webhook-handler', sev: 'High', cls: 'sev-high', std: 'Webhook / CWE-400' },
    { id: 'rollback-storm', sev: 'High', cls: 'sev-high', std: 'PG MVCC / Reliability' },
    { id: 'select-for-update-contention', sev: 'High', cls: 'sev-high', std: 'Lock Contention' }
  ],
  performance: [
    { id: 'n-plus-one', sev: 'Perf', cls: 'sev-perf', std: 'PG & ORM' },
    { id: 'duplicate-fetch', sev: 'Perf', cls: 'sev-perf', std: 'Query Hygiene' },
    { id: 'slow-db', sev: 'Perf', cls: 'sev-perf', std: 'PG Performance' },
    { id: 'app-overhead', sev: 'Perf', cls: 'sev-perf', std: 'App Latency' },
    { id: 'unbounded-select', sev: 'Perf', cls: 'sev-perf', std: 'OWASP API4' },
    { id: 'chatty-endpoint', sev: 'Perf', cls: 'sev-perf', std: 'Round-Trip Latency' },
    { id: 'large-in-clause-params', sev: 'Perf', cls: 'sev-perf', std: 'Query Plan Cache' },
    { id: 'select-star', sev: 'Perf', cls: 'sev-perf', std: 'Query Hygiene (opt-in)' },
    { id: 'deep-offset-pagination', sev: 'Perf', cls: 'sev-perf', std: 'Keyset Pagination' },
    { id: 'leading-wildcard-like', sev: 'Perf', cls: 'sev-perf', std: 'Indexability' },
    { id: 'unindexed-jsonb-filter', sev: 'Perf', cls: 'sev-perf', std: 'GIN Index' }
  ],
  hygiene: [
    { id: 'payload-bloat', sev: 'Perf', cls: 'sev-perf', std: 'OWASP API4' },
    { id: 'empty-transaction-noop', sev: 'Perf', cls: 'sev-perf', std: 'Tx Hygiene' },
    { id: 'oversized-request-body', sev: 'Perf', cls: 'sev-perf', std: 'CWE-770' }
  ],
  ai_agentic: [
    { id: 'excessive-agency-unscoped-write', sev: 'Critical', cls: 'sev-critical', std: 'OWASP LLM06:2025' },
    { id: 'agent-pii-context-exfiltration', sev: 'Critical', cls: 'sev-critical', std: 'OWASP LLM02 / CWE-200' },
    { id: 'ai-generated-raw-sql-risk', sev: 'Critical', cls: 'sev-critical', std: 'OWASP LLM05 / CWE-89' }
  ]
};

const ruleListEl = document.getElementById('rule-pack-list');

function renderRulePack(packKey) {
  if (!ruleListEl) return;
  const rules = RULE_PACKS[packKey] || RULE_PACKS.security;
  const frag = document.createDocumentFragment();
  for (const item of rules) {
    const li = document.createElement('li');
    li.className = 'rule-row';

    const idSpan = document.createElement('span');
    idSpan.className = 'rule-id';
    idSpan.textContent = item.id;

    const metaSpan = document.createElement('span');
    metaSpan.className = 'rule-meta';

    const stdSpan = document.createElement('span');
    stdSpan.className = 'rule-std';
    stdSpan.textContent = item.std;

    const sevSpan = document.createElement('span');
    sevSpan.className = `sev-badge ${item.cls}`;
    sevSpan.textContent = item.sev;

    metaSpan.append(stdSpan, sevSpan);
    li.append(idSpan, metaSpan);
    frag.appendChild(li);
  }
  ruleListEl.replaceChildren(frag);
}

initTabGroup('[data-tablist="rule-packs"]', (tab) => {
  const pack = tab.dataset.pack || 'security';
  renderRulePack(pack);
});

initTabGroup('[data-tablist="install-methods"]');

// 3. Copy-to-Clipboard Controls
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
