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
