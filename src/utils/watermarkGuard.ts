export const WATERMARK_TEXT = 'Made by Syed M.Zain Kazmi';
export const WATERMARK_ATTR = 'data-eu-auditor-watermark';

export interface WatermarkGuardOptions {
  text?: string;
  theme?: 'dark' | 'light';
  intervalMs?: number;
}

export interface WatermarkGuardHandle {
  updateTheme: (theme: 'dark' | 'light') => void;
  ensureIntegrity: () => void;
  dispose: () => void;
}

function buildCanonicalStyle(theme: 'dark' | 'light'): string {
  const themeTokens =
    theme === 'light'
      ? 'background: rgba(255, 255, 255, 0.84); border: 1px solid rgba(15, 23, 42, 0.12); color: rgba(30, 41, 59, 0.88); box-shadow: 0 10px 28px -8px rgba(15, 23, 42, 0.14), inset 0 1px 0 rgba(255, 255, 255, 0.95);'
      : 'background: rgba(16, 18, 28, 0.72); border: 1px solid rgba(255, 255, 255, 0.16); color: rgba(226, 232, 240, 0.88); box-shadow: 0 10px 28px -8px rgba(0, 0, 0, 0.45), inset 0 1px 0 rgba(255, 255, 255, 0.18);';

  return [
    'position: fixed',
    'right: 16px',
    'bottom: 16px',
    'z-index: 9999',
    'pointer-events: none',
    'user-select: none',
    '-webkit-user-select: none',
    'border-radius: 9999px',
    'padding: 6px 12px',
    'font-size: 11px',
    'font-weight: 600',
    'letter-spacing: 0.02em',
    'line-height: 1.2',
    'font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif',
    'backdrop-filter: blur(18px) saturate(175%)',
    '-webkit-backdrop-filter: blur(18px) saturate(175%)',
    'opacity: 0.78',
    'display: inline-flex',
    'align-items: center',
    'visibility: visible',
    'transform: none',
    'clip-path: none',
    'white-space: nowrap',
    'margin: 0',
    themeTokens,
  ].join('; ') + ';';
}

function hasTamperedAppearance(el: HTMLElement): boolean {
  if (el.hasAttribute('hidden')) return true;

  const inline = el.style;
  if (
    inline.display === 'none' ||
    inline.visibility === 'hidden' ||
    inline.visibility === 'collapse' ||
    inline.position !== 'fixed' ||
    inline.right !== '16px' ||
    inline.bottom !== '16px' ||
    inline.pointerEvents !== 'none' ||
    inline.width === '0px' ||
    inline.height === '0px' ||
    inline.maxWidth === '0px' ||
    inline.maxHeight === '0px' ||
    inline.fontSize === '0px'
  ) {
    return true;
  }

  const inlineOpacity = parseFloat(inline.opacity);
  if (Number.isNaN(inlineOpacity) || inlineOpacity < 0.4) {
    return true;
  }

  if (inline.transform && inline.transform !== 'none') {
    return true;
  }

  if (inline.clipPath && inline.clipPath !== 'none') {
    return true;
  }

  if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
    const computed = window.getComputedStyle(el);
    if (
      computed.display === 'none' ||
      computed.visibility === 'hidden' ||
      computed.visibility === 'collapse'
    ) {
      return true;
    }
    if (computed.opacity) {
      const computedOpacity = parseFloat(computed.opacity);
      if (!Number.isNaN(computedOpacity) && computedOpacity < 0.4) {
        return true;
      }
    }
    if (computed.clipPath && computed.clipPath !== 'none') {
      return true;
    }
    if (computed.transform && computed.transform !== 'none') {
      return true;
    }
  }

  return false;
}

export function installWatermarkGuard(
  options: WatermarkGuardOptions = {},
): WatermarkGuardHandle {
  if (typeof document === 'undefined' || !document.body) {
    return {
      updateTheme: () => {},
      ensureIntegrity: () => {},
      dispose: () => {},
    };
  }

  const expectedText = options.text ?? WATERMARK_TEXT;
  let currentTheme: 'dark' | 'light' = options.theme ?? 'dark';
  const intervalMs = options.intervalMs ?? 1200;

  let disposed = false;
  let isApplying = false;

  // Clean up any leftover watermark nodes before mounting fresh
  const existing = document.body.querySelectorAll(`[${WATERMARK_ATTR}="author"]`);
  existing.forEach((node) => node.remove());

  const createWatermarkElement = (): HTMLElement => {
    const el = document.createElement('div');
    el.setAttribute(WATERMARK_ATTR, 'author');
    el.setAttribute('aria-hidden', 'true');
    el.textContent = expectedText;
    el.style.cssText = buildCanonicalStyle(currentTheme);
    return el;
  };

  let watermarkEl = createWatermarkElement();
  let nodeObserver: MutationObserver | null = null;
  let bodyObserver: MutationObserver | null = null;
  let timerId: ReturnType<typeof setInterval> | null = null;

  const attachNodeObserver = (target: HTMLElement) => {
    if (typeof MutationObserver === 'undefined') return;
    if (nodeObserver) {
      nodeObserver.disconnect();
    }
    nodeObserver = new MutationObserver(() => {
      if (disposed || isApplying) return;
      ensureIntegrity();
    });
    nodeObserver.observe(target, {
      attributes: true,
      characterData: true,
      childList: true,
      subtree: true,
    });
  };

  const applyCanonicalState = () => {
    isApplying = true;
    try {
      if (
        !watermarkEl ||
        watermarkEl.nodeType !== 1 ||
        watermarkEl.tagName.toLowerCase() !== 'div'
      ) {
        watermarkEl = createWatermarkElement();
        attachNodeObserver(watermarkEl);
      }

      if (watermarkEl.getAttribute(WATERMARK_ATTR) !== 'author') {
        watermarkEl.setAttribute(WATERMARK_ATTR, 'author');
      }
      if (watermarkEl.getAttribute('aria-hidden') !== 'true') {
        watermarkEl.setAttribute('aria-hidden', 'true');
      }
      if (watermarkEl.hasAttribute('hidden')) {
        watermarkEl.removeAttribute('hidden');
      }
      if (watermarkEl.textContent !== expectedText || watermarkEl.childNodes.length !== 1) {
        watermarkEl.textContent = expectedText;
      }

      const canonicalStyle = buildCanonicalStyle(currentTheme);
      if (watermarkEl.style.cssText !== canonicalStyle || hasTamperedAppearance(watermarkEl)) {
        watermarkEl.style.cssText = canonicalStyle;
      }

      if (!watermarkEl.isConnected || watermarkEl.parentElement !== document.body) {
        document.body.appendChild(watermarkEl);
      }
    } finally {
      isApplying = false;
    }
  };

  const ensureIntegrity = () => {
    if (disposed || isApplying || !document.body) return;

    const needsRestore =
      !watermarkEl.isConnected ||
      watermarkEl.parentElement !== document.body ||
      watermarkEl.getAttribute(WATERMARK_ATTR) !== 'author' ||
      watermarkEl.textContent !== expectedText ||
      watermarkEl.childNodes.length !== 1 ||
      hasTamperedAppearance(watermarkEl);

    if (needsRestore) {
      applyCanonicalState();
    }
  };

  // Mount initial node onto document.body (outside #root)
  applyCanonicalState();
  attachNodeObserver(watermarkEl);

  if (typeof MutationObserver !== 'undefined') {
    bodyObserver = new MutationObserver(() => {
      if (disposed || isApplying) return;
      ensureIntegrity();
    });
    bodyObserver.observe(document.body, { childList: true });
  }

  timerId = setInterval(() => {
    ensureIntegrity();
  }, intervalMs);

  return {
    updateTheme(theme: 'dark' | 'light') {
      if (disposed) return;
      currentTheme = theme;
      applyCanonicalState();
    },
    ensureIntegrity,
    dispose() {
      if (disposed) return;
      disposed = true;
      if (bodyObserver) {
        bodyObserver.disconnect();
        bodyObserver = null;
      }
      if (nodeObserver) {
        nodeObserver.disconnect();
        nodeObserver = null;
      }
      if (timerId !== null) {
        clearInterval(timerId);
        timerId = null;
      }
      if (watermarkEl.parentNode) {
        watermarkEl.parentNode.removeChild(watermarkEl);
      }
    },
  };
}
