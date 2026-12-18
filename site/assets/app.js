// Vein landing page interactive controller (local Lenis smooth scroll only)

import Lenis from './vendor/lenis.mjs';

const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
const liveRegion = document.getElementById('sr-status');

// 0. Lenis Smooth Scroll (disabled automatically for reduced motion)
let lenis = null;
let lenisRafId = null;

function startLenis() {
  if (lenis || prefersReducedMotion.matches) return;
  lenis = new Lenis({
    duration: 1.1,
    easing: (t) => Math.min(1, 1.001 - Math.pow(2, -10 * t)),
    smoothWheel: true,
    anchors: {
      offset: -68
    }
  });
  window.__veinLenis = lenis;
  function raf(time) {
    if (!lenis) return;
    lenis.raf(time);
    lenisRafId = requestAnimationFrame(raf);
  }
  lenisRafId = requestAnimationFrame(raf);
}

function stopLenis() {
  if (lenisRafId !== null) {
    cancelAnimationFrame(lenisRafId);
    lenisRafId = null;
  }
  if (lenis) {
    lenis.destroy();
    lenis = null;
    delete window.__veinLenis;
  }
}

startLenis();
prefersReducedMotion.addEventListener('change', (ev) => {
  if (ev.matches) stopLenis();
  else startLenis();
});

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

initTabGroup('[data-tablist="install-methods"]');

// 4. Copy-to-Clipboard Controls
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
    const isIconOnly = btn.dataset.copyIcon === 'true';
    if (isIconOnly) {
      const copySvg = btn.querySelector('[data-icon-copy]');
      const checkSvg = btn.querySelector('[data-icon-check]');
      if (copySvg) copySvg.style.display = 'none';
      if (checkSvg) checkSvg.style.display = 'block';
    } else {
      btn.textContent = 'Copied';
    }
    announce(`Copied command: ${text}`);
    setTimeout(() => {
      btn.dataset.copied = 'false';
      if (isIconOnly) {
        const copySvg = btn.querySelector('[data-icon-copy]');
        const checkSvg = btn.querySelector('[data-icon-check]');
        if (copySvg) copySvg.style.display = 'block';
        if (checkSvg) checkSvg.style.display = 'none';
      } else {
        btn.textContent = defaultLabel;
      }
    }, 1800);
  });
}

// 5. Interactive Architecture Flow Graph (Keel-style asymmetric 4-column SVG wiring)
const treeStage = document.querySelector('[data-tree-stage]');
const treeWires = document.querySelector('[data-tree-wires]');
const TREE_EDGES = [
  ['browser', 'http-proxy'],
  ['backend', 'pg-proxy'],
  ['http-proxy', 'engine'],
  ['pg-proxy', 'engine'],
  ['pg-proxy', 'postgres'],
  ['engine', 'canvas'],
  ['engine', 'mcp'],
  ['engine', 'ci-gate']
];

function computeActiveSet(nodeId) {
  const next = new Set([nodeId]);
  let downAdded = true;
  while (downAdded) {
    downAdded = false;
    for (const [from, to] of TREE_EDGES) {
      if (next.has(from) && !next.has(to)) {
        next.add(to);
        downAdded = true;
      }
    }
  }
  const upstream = new Set([nodeId]);
  let upAdded = true;
  while (upAdded) {
    upAdded = false;
    for (const [from, to] of TREE_EDGES) {
      if (upstream.has(to) && !upstream.has(from)) {
        upstream.add(from);
        next.add(from);
        upAdded = true;
      }
    }
  }
  return next;
}

let activeNodeSet = computeActiveSet('browser');

function drawTreeWires() {
  if (!treeStage || !treeWires) return;
  const isVertical = window.innerWidth <= 960;

  const stageRect = treeStage.getBoundingClientRect();
  if (stageRect.width === 0 || stageRect.height === 0) return;

  treeWires.setAttribute('viewBox', `0 0 ${stageRect.width} ${stageRect.height}`);
  treeWires.setAttribute('width', String(stageRect.width));
  treeWires.setAttribute('height', String(stageRect.height));

  const baseMarkup = [];
  const activeMarkup = [];
  for (const [fromId, toId] of TREE_EDGES) {
    const fromEl = treeStage.querySelector(`[data-tree-node="${fromId}"]`);
    const toEl = treeStage.querySelector(`[data-tree-node="${toId}"]`);
    if (!fromEl || !toEl) continue;

    const fRect = fromEl.getBoundingClientRect();
    const tRect = toEl.getBoundingClientRect();
    let d;
    if (isVertical) {
      const x1 = fRect.left - stageRect.left + fRect.width / 2;
      const y1 = fRect.bottom - stageRect.top;
      const x2 = tRect.left - stageRect.left + tRect.width / 2;
      const y2 = tRect.top - stageRect.top;
      const dy = Math.max(18, Math.abs(y2 - y1) * 0.52);
      d = `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${x1.toFixed(1)} ${(y1 + dy).toFixed(1)}, ${x2.toFixed(1)} ${(y2 - dy).toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`;
    } else {
      const x1 = fRect.right - stageRect.left;
      const y1 = fRect.top - stageRect.top + fRect.height / 2;
      const x2 = tRect.left - stageRect.left;
      const y2 = tRect.top - stageRect.top + tRect.height / 2;
      const dx = Math.max(24, (x2 - x1) * 0.5);
      d = `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${(x1 + dx).toFixed(1)} ${y1.toFixed(1)}, ${(x2 - dx).toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`;
    }
    const isActive = activeNodeSet.has(fromId) && activeNodeSet.has(toId);
    if (isActive) {
      activeMarkup.push(`<path class="tree-wire is-active" d="${d}" />`);
    } else {
      baseMarkup.push(`<path class="tree-wire" d="${d}" />`);
    }
  }
  treeWires.innerHTML = baseMarkup.join('') + activeMarkup.join('');
}

function setActiveTreeNode(nodeId) {
  if (!treeStage) return;
  activeNodeSet = computeActiveSet(nodeId);
  treeStage.querySelectorAll('[data-tree-node]').forEach((el) => {
    const id = el.getAttribute('data-tree-node');
    const isActive = Boolean(id && activeNodeSet.has(id));
    el.classList.toggle('is-active', isActive);
    el.setAttribute('aria-pressed', isActive ? 'true' : 'false');
  });
  drawTreeWires();
}

if (treeStage && treeWires) {
  treeStage.querySelectorAll('[data-tree-node]').forEach((el) => {
    const id = el.getAttribute('data-tree-node');
    if (!id) return;
    el.addEventListener('click', () => setActiveTreeNode(id));
    el.addEventListener('mouseenter', () => setActiveTreeNode(id));
    el.addEventListener('focus', () => setActiveTreeNode(id));
  });

  requestAnimationFrame(drawTreeWires);
  window.addEventListener('resize', drawTreeWires);
  if ('ResizeObserver' in window) {
    const ro = new ResizeObserver(drawTreeWires);
    ro.observe(treeStage);
  }
  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(drawTreeWires).catch(() => {});
  }
}

// 5. Mobile Slide-Over Sidebar Drawer
const mobileMenuBtn = document.getElementById('mobile-menu-btn');
const mobileDrawer = document.getElementById('mobile-drawer');
const mobileBackdrop = document.getElementById('mobile-drawer-backdrop');
const mobileCloseBtn = document.getElementById('mobile-drawer-close');
let drawerOpen = false;

function setDrawerOpen(nextOpen) {
  if (!mobileDrawer || !mobileBackdrop || !mobileMenuBtn) return;
  if (drawerOpen === nextOpen) return;
  drawerOpen = nextOpen;

  mobileDrawer.classList.toggle('is-open', nextOpen);
  mobileBackdrop.classList.toggle('is-open', nextOpen);
  mobileMenuBtn.setAttribute('aria-expanded', nextOpen ? 'true' : 'false');
  mobileDrawer.setAttribute('aria-hidden', nextOpen ? 'false' : 'true');

  if (nextOpen) {
    mobileDrawer.removeAttribute('inert');
    document.body.style.overflow = 'hidden';
    if (lenis) lenis.stop();
    announce('Navigation menu opened.');
  } else {
    mobileDrawer.setAttribute('inert', '');
    document.body.style.overflow = '';
    if (lenis) lenis.start();
    announce('Navigation menu closed.');
  }
}

if (mobileMenuBtn && mobileDrawer && mobileBackdrop) {
  mobileMenuBtn.addEventListener('click', () => {
    setDrawerOpen(!drawerOpen);
  });

  if (mobileCloseBtn) {
    mobileCloseBtn.addEventListener('click', () => {
      setDrawerOpen(false);
      mobileMenuBtn.focus();
    });
  }

  mobileBackdrop.addEventListener('click', () => {
    setDrawerOpen(false);
  });

  mobileDrawer.querySelectorAll('[data-drawer-link]').forEach((link) => {
    link.addEventListener('click', (ev) => {
      const href = link.getAttribute('href') || '';
      if (href.startsWith('#')) {
        ev.preventDefault();
        setDrawerOpen(false);
        const targetEl = href === '#top' ? document.body : document.querySelector(href);
        if (targetEl) {
          requestAnimationFrame(() => {
            if (lenis && href !== '#top') {
              lenis.scrollTo(targetEl, { offset: -64 });
            } else if (lenis && href === '#top') {
              lenis.scrollTo(0);
            } else {
              const top =
                href === '#top'
                  ? 0
                  : Math.max(0, targetEl.getBoundingClientRect().top + window.scrollY - 64);
              window.scrollTo({ top, behavior: prefersReducedMotion.matches ? 'auto' : 'smooth' });
            }
          });
        }
        return;
      }
      setDrawerOpen(false);
    });
  });

  window.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && drawerOpen) {
      setDrawerOpen(false);
      mobileMenuBtn.focus();
    }
  });

  window.addEventListener('resize', () => {
    if (drawerOpen && window.innerWidth > 768) {
      setDrawerOpen(false);
    }
  });
}
