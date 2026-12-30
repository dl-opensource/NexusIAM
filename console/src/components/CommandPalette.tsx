import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Input, Modal, Typography, type InputRef } from 'antd';
import { useNavigate } from 'react-router-dom';
import { SearchOutlined } from '@ant-design/icons';
import { appRoutes } from '@/routes';
import { formatKeys } from '@/hooks/useConsoleShortcuts';
import { useSession } from '@/store/session';

/** 最近访问只存路径，最多留 8 条；搜索框空着时优先把它们顶上来。 */
const RECENTS_KEY = 'nexusiam.console.recents';
const RECENTS_LIMIT = 8;

/** 面板里的一条可执行项：页面跳转或一个动作命令。 */
interface Entry {
  key: string;
  title: string;
  /** 分组名，画在行尾当上下文；页面取菜单分组，命令自己给一个 */
  group: string;
  /** 页面路径；命令没有路径 */
  path?: string;
  permission?: string;
  /** 右侧显示的按键提示（已按平台格式化） */
  hint?: string;
  icon?: ReactNode;
  /** 预先拼好的检索文本，避免每次按键都重拼一遍 */
  haystack: string;
  run: () => void;
}

/** 外部传入的动作命令。 */
export interface PaletteCommand {
  key: string;
  title: string;
  group: string;
  hint?: string;
  icon?: ReactNode;
  /** 额外的检索词，比如「明暗」之于「切换主题」 */
  keywords?: string[];
  run: () => void;
}

export interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  commands?: PaletteCommand[];
}

/**
 * 页面搜索 / 命令面板（`Ctrl+K`）。
 *
 * <p>控制台的 55 个页面分在 12 个导航组里，靠菜单逐项展开找页面，在高频使用者身上是负担。
 * 这一层直接读路由表，**与侧边菜单同一套权限过滤**：菜单里不出现的页面，这里也搜不到 ——
 * 否则搜索就变成了一个「告诉你有这个地方但你进不去」的清单。</p>
 */
export function CommandPalette({ open, onClose, commands = [] }: CommandPaletteProps) {
  const navigate = useNavigate();
  const { hasPermission } = useSession();
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const inputRef = useRef<InputRef>(null);
  const listRef = useRef<HTMLDivElement>(null);

  const recents = useMemo(() => (open ? readRecents() : []), [open]);

  const entries = useMemo<Entry[]>(() => {
    const pages: Entry[] = appRoutes
      .filter((route) => !route.hideInMenu && (!route.permission || hasPermission(route.permission)))
      .map((route) => ({
        key: `page:${route.path}`,
        title: route.title,
        group: route.group ?? '页面',
        path: route.path,
        permission: route.permission,
        icon: route.icon,
        haystack: [route.title, route.group, route.path, route.permission].join(' ').toLowerCase(),
        run: () => navigate(route.path),
      }));
    const actions: Entry[] = commands.map((command) => ({
      key: command.key,
      title: command.title,
      group: command.group,
      hint: command.hint,
      icon: command.icon,
      haystack: [command.title, command.group, ...(command.keywords ?? [])].join(' ').toLowerCase(),
      run: command.run,
    }));
    return [...pages, ...actions];
  }, [commands, hasPermission, navigate]);

  const results = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) {
      // 空查询时按「最近访问 → 其余页面 → 命令」排，让最常用的浮在上面
      const rank = (entry: Entry) => (entry.path ? recents.indexOf(entry.path) : -1);
      return [...entries].sort((a, b) => {
        const left = rank(a);
        const right = rank(b);
        if (left >= 0 || right >= 0) {
          if (left < 0) return 1;
          if (right < 0) return -1;
          return left - right;
        }
        return (a.path ? 0 : 1) - (b.path ? 0 : 1);
      });
    }
    return entries
      .map((entry) => ({ entry, score: scoreOf(entry, needle) }))
      .filter((item) => item.score > 0)
      .sort((a, b) => b.score - a.score || a.entry.title.length - b.entry.title.length)
      .map((item) => item.entry);
  }, [entries, query, recents]);

  // 结果集一变，光标必须回到有效范围，否则 Enter 会落在一个已经不存在的行上
  useEffect(() => {
    setActive((current) => (results.length === 0 ? 0 : Math.min(current, results.length - 1)));
  }, [results]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActive(0);
    }
  }, [open]);

  /**
   * 将键盘选中的行滚动进可视区。
   *
   * <p>列表只有 340px 高、约可容纳十行，而候选是全部五十多个页面：不滚动时按几次方向键
   * 高亮即移出可视区，用户无法确定回车会打开哪一页，而该面板主要依赖键盘操作。</p>
   *
   * <p>手动计算 scrollTop 而不是 scrollIntoView：后者会连带滚动祖先容器，使整个弹窗偏移。</p>
   */
  useEffect(() => {
    const list = listRef.current;
    const row = list?.querySelector<HTMLElement>(`[data-palette-index="${active}"]`);
    if (!list || !row) {
      return;
    }
    const top = row.offsetTop;
    const bottom = top + row.offsetHeight;
    if (top < list.scrollTop) {
      list.scrollTop = top;
    } else if (bottom > list.scrollTop + list.clientHeight) {
      list.scrollTop = bottom - list.clientHeight;
    }
  }, [active, results]);

  const pick = (entry: Entry | undefined) => {
    if (!entry) {
      return;
    }
    if (entry.path) {
      rememberVisit(entry.path);
    }
    entry.run();
    onClose();
  };

  const move = (delta: number) => {
    setActive((current) => {
      if (results.length === 0) {
        return 0;
      }
      return (current + delta + results.length) % results.length;
    });
  };

  return (
    <Modal
      open={open}
      onCancel={onClose}
      footer={null}
      closable={false}
      width={560}
      styles={{ body: { padding: 0 } }}
      destroyOnHidden
      afterOpenChange={(visible) => {
        if (visible) {
          inputRef.current?.focus();
        }
      }}
    >
      <div style={{ borderBottom: 'var(--nx-line-width, 1px) solid var(--nx-line)', padding: '10px 12px' }}>
        <Input
          ref={inputRef}
          variant="borderless"
          allowClear
          placeholder="搜索页面或命令：名称、路径、分组、权限码"
          prefix={<SearchOutlined style={{ color: 'var(--nx-faint)' }} />}
          value={query}
          // 焦点始终留在输入框里，读屏需依靠这几个属性才能得知下方存在列表以及当前所在项
          role="combobox"
          aria-expanded
          aria-autocomplete="list"
          aria-controls="nx-palette-list"
          aria-activedescendant={results.length > 0 ? `nx-palette-opt-${active}` : undefined}
          aria-label="搜索页面或命令"
          onChange={(event) => setQuery(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === 'ArrowDown') {
              event.preventDefault();
              move(1);
            } else if (event.key === 'ArrowUp') {
              event.preventDefault();
              move(-1);
            } else if (event.key === 'Enter') {
              event.preventDefault();
              pick(results[active]);
            } else if (event.key === 'Escape') {
              event.preventDefault();
              onClose();
            }
          }}
        />
      </div>

      <div role="listbox" id="nx-palette-list" ref={listRef} className="nx-palette-list" aria-label="搜索结果">
        {results.length === 0 ? (
          <div className="nx-palette-empty">
            <div>没有匹配的页面或命令。</div>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              这里与侧边菜单用同一套权限过滤：没有读权限的页面搜不到，也不该搜得到。
            </Typography.Text>
          </div>
        ) : (
          results.map((entry, index) => (
            <div
              key={entry.key}
              id={`nx-palette-opt-${index}`}
              data-palette-index={index}
              role="option"
              aria-selected={index === active}
              className={`nx-palette-item${index === active ? ' nx-palette-item--active' : ''}`}
              onMouseEnter={() => setActive(index)}
              onClick={() => pick(entry)}
            >
              <span className="nx-palette-icon">{entry.icon}</span>
              <span style={{ minWidth: 0 }}>
                <span className="nx-palette-title">{entry.title}</span>
                <span className="nx-palette-group">{entry.group}</span>
              </span>
              {entry.path ? <span className="nx-mono nx-palette-path">{entry.path}</span> : null}
              {entry.hint ? <kbd className="nx-kbd">{entry.hint}</kbd> : null}
            </div>
          ))
        )}
      </div>

      <div className="nx-palette-foot">
        <span><kbd className="nx-kbd">↑↓</kbd> 选择</span>
        <span><kbd className="nx-kbd">{formatKeys('enter')}</kbd> 打开</span>
        <span><kbd className="nx-kbd">{formatKeys('esc')}</kbd> 关闭</span>
        <span className="nx-palette-foot-spacer" />
        <span>{results.length} 项</span>
      </div>
    </Modal>
  );
}

/**
 * 打分：命中得越靠前缀、越靠标题，分越高；都没命中返回 0（不出现）。
 *
 * <p>额外留了一条「字符按顺序出现即可」的宽松匹配，用来接住 `yyjs` 找「用户应用」这类
 * 首字母式输入。它排在所有精确命中之后，不会挤掉正常结果。</p>
 */
function scoreOf(entry: Entry, needle: string): number {
  const title = entry.title.toLowerCase();
  if (title.startsWith(needle)) {
    return 100;
  }
  if (title.includes(needle)) {
    return 80;
  }
  if (entry.group.toLowerCase().includes(needle)) {
    return 60;
  }
  if (entry.path?.toLowerCase().includes(needle)) {
    return 55;
  }
  if (entry.permission?.toLowerCase().includes(needle)) {
    return 50;
  }
  if (entry.haystack.includes(needle)) {
    return 40;
  }
  return isSubsequence(title, needle) ? 20 : 0;
}

function isSubsequence(text: string, needle: string): boolean {
  let cursor = 0;
  for (const char of needle) {
    const found = text.indexOf(char, cursor);
    if (found < 0) {
      return false;
    }
    cursor = found + 1;
  }
  return needle.length > 0;
}

/** 记录一次访问；隐私模式下 localStorage 会抛异常，静默放弃，该项仅为增强功能。 */
export function rememberVisit(path: string): void {
  try {
    const rest = readRecents().filter((item) => item !== path);
    localStorage.setItem(RECENTS_KEY, JSON.stringify([path, ...rest].slice(0, RECENTS_LIMIT)));
  } catch {
    // 忽略：无法记录最近访问不影响任何功能
  }
}

function readRecents(): string[] {
  try {
    const raw = localStorage.getItem(RECENTS_KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === 'string') : [];
  } catch {
    return [];
  }
}
