import { useEffect, useRef, type ReactNode } from 'react';

/**
 * 控制台快捷键。
 *
 * <p>只做「注册表 + 一个全局监听」这么点事：绑定写在调用方，匹配与让路规则写在这里，
 * 这样每一处都能声明「打字的时候别抢我的键」。</p>
 */
export interface ShortcutBinding {
  /**
   * 归一化后的组合键：`mod+k`、`alt+s`、`shift+g`、单键写 `[` 或 `?`。
   *
   * `mod` 在 macOS 上是 ⌘、其余平台是 Ctrl —— 两套键位各写一遍会在某个平台上失灵，
   * 所以只留一个名字。
   */
  keys: string;
  /** 帮助面板里显示的简短说明 */
  label: string;
  /** 面板里的分组标题，同一分组的条目挨着排 */
  group?: string;
  /** 图标，仅帮助面板用 */
  icon?: ReactNode;
  /**
   * 焦点在输入框里时是否让路，默认 `true`。
   *
   * 单键绑定（`[`、`?`）必须让路，否则在搜索框里敲一个方括号就把侧边栏折叠了；
   * 带 `mod` 的组合键可以让路关闭（`mod+k` 在输入框里也该能唤起搜索）。
   */
  requireIdle?: boolean;
  /** 命中后的动作 */
  action: () => void;
}

/** macOS 判定：只在模块加载时算一次，运行期平台不会变。 */
const IS_MAC = typeof navigator !== 'undefined'
  && (/Mac|iPhone|iPad|iPod/i.test(navigator.platform ?? '') || /Mac OS X/i.test(navigator.userAgent ?? ''));

/** 功能够用的展示名：单字母大写，方向用箭头，其余按通行写法。 */
const KEY_LABELS: Record<string, string> = {
  space: 'Space',
  esc: 'Esc',
  enter: 'Enter',
  tab: 'Tab',
  backspace: '⌫',
  up: '↑',
  down: '↓',
  left: '←',
  right: '→',
};

/**
 * 把 `mod+k` 翻成人能读的写法（macOS 上 ⌘K，其余 Ctrl+K）。
 *
 * 帮助面板与顶栏提示均使用它，避免「⌘K / Ctrl+K / mod+k」三套写法互不一致。
 */
export function formatKeys(keys: string, mac: boolean = IS_MAC): string {
  const parts = keys.split('+');
  const key = parts[parts.length - 1];
  const keyLabel = KEY_LABELS[key] ?? (key.length === 1 ? key.toUpperCase() : key);
  const modifiers = parts.slice(0, -1);
  if (mac) {
    const symbols: Record<string, string> = { mod: '⌘', alt: '⌥', shift: '⇧' };
    return modifiers.map((item) => symbols[item] ?? item).join('') + keyLabel;
  }
  const words: Record<string, string> = { mod: 'Ctrl', alt: 'Alt', shift: 'Shift' };
  const head = modifiers.map((item) => words[item] ?? item);
  return [...head, keyLabel].join('+');
}

/** 焦点是否落在「正在打字」的元素上。 */
export function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) {
    return false;
  }
  const tag = target.tagName;
  return target.isContentEditable || tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
}

/**
 * 将一次按键归一化为 `keys` 的写法。
 *
 * <p>符号键存在一处约束：`?` 在绝大多数布局上由 `shift+/` 输入，而 `event.key` 直接就是 `?`。
 * 此时再拼入 shift 会得到 `shift+?`，即要求绑定写成无法输入的组合。
 * 因此非字母数字的单字符不再叠加 shift。</p>
 */
function comboOf(event: KeyboardEvent): string {
  const parts: string[] = [];
  const primary = IS_MAC ? event.metaKey : event.ctrlKey;
  if (primary) {
    parts.push('mod');
  }
  if (event.altKey) {
    parts.push('alt');
  }
  const key = keyName(event.key);
  const symbol = key.length === 1 && !/[a-z0-9]/.test(key);
  if (event.shiftKey && !symbol) {
    parts.push('shift');
  }
  parts.push(key);
  return parts.join('+');
}

function keyName(key: string): string {
  if (!key) {
    return '';
  }
  if (key === ' ') {
    return 'space';
  }
  const named: Record<string, string> = {
    Escape: 'esc',
    Enter: 'enter',
    Tab: 'tab',
    Backspace: 'backspace',
    ArrowUp: 'up',
    ArrowDown: 'down',
    ArrowLeft: 'left',
    ArrowRight: 'right',
  };
  return named[key] ?? key.toLowerCase();
}

/**
 * 挂一组全局快捷键。
 *
 * <p>监听只挂在 `window` 上：控制台是单页应用，没有一个「当前活动元素」的概念值得为此
 * 再引一层上下文。回调走 ref 取最新值，绑定数组每次渲染换新引用也不会反复装卸监听器。</p>
 */
export function useConsoleShortcuts(bindings: ShortcutBinding[], enabled = true): void {
  const latest = useRef(bindings);

  useEffect(() => {
    latest.current = bindings;
  }, [bindings]);

  useEffect(() => {
    if (!enabled) {
      return;
    }
    const handler = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.repeat) {
        return;
      }
      const combo = comboOf(event);
      const hit = latest.current.find((binding) => binding.keys === combo);
      if (!hit) {
        return;
      }
      if ((hit.requireIdle ?? true) && isTypingTarget(event.target)) {
        return;
      }
      event.preventDefault();
      hit.action();
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, [enabled]);
}
