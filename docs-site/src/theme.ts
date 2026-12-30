/**
 * 明暗档位。
 *
 * 与控制台同源的做法：档位写在 `<html data-theme>` 上，CSS 只依赖该属性。
 * 未手动选择时跟随系统，手动选择后持久化，键名与控制台的 `nexusiam.theme` 区分开，
 * 避免同域部署时互相覆盖。
 */

const KEY = 'nxi-docs-theme';
export type Mode = 'light' | 'dark';

function system(): Mode {
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

export function currentMode(): Mode {
  try {
    const stored = window.localStorage.getItem(KEY);
    if (stored === 'light' || stored === 'dark') return stored;
  } catch {
    /* 隐私模式下 localStorage 不可用，退回系统档位 */
  }
  return system();
}

export function applyMode(mode: Mode): void {
  document.documentElement.dataset.theme = mode;
  document.documentElement.style.colorScheme = mode;
}

export function toggleMode(): Mode {
  const next: Mode = (document.documentElement.dataset.theme as Mode) === 'dark' ? 'light' : 'dark';
  applyMode(next);
  try {
    window.localStorage.setItem(KEY, next);
  } catch {
    /* 存不下就算了，本次会话内仍然生效 */
  }
  return next;
}

applyMode(currentMode());
