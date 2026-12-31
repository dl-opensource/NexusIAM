/**
 * 搜索面板。
 *
 * 索引在本机内存里（见 `search.ts`），不发请求。键盘可达是硬要求：
 * `↑ ↓` 选择、`Enter` 打开、`Esc` 关闭，结果区随选择滚动。
 *
 * 结果按当前档位出：已翻译的页面在英文档显示英文标题与摘要，未翻译的仍显示中文——
 * 检索的是这一档下真正会读到的那份正文，而不是另一语言的索引。
 */
import { useEffect, useMemo, useRef, useState } from 'react';
import { groupLabel, UI, useLang } from '../i18n';
import { markSegments, search } from '../search';
import { navigate, routeHref } from '../router';
import { Close, SearchIcon } from './Icons';

/** 卸载前留给退场的时间，与 styles.css 的 --dur-2 对应；改一处要同时改另一处。 */
const CLOSE_MS = 220;

export function SearchDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const lang = useLang();
  const ui = UI[lang];
  const [query, setQuery] = useState('');
  const [cursor, setCursor] = useState(0);
  const [mounted, setMounted] = useState(open);
  const [atOpen, setAtOpen] = useState(open);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  const hits = useMemo(() => (query.trim() ? search(query, lang) : []), [query, lang]);
  const terms = useMemo(() => query.trim().toLowerCase().split(/\s+/).filter(Boolean), [query]);

  // 进出场都要有起点：先挂载、下一帧再翻 data-open，transition 才有得跑；
  // 关闭时反过来，等退场走完才卸载。
  useEffect(() => {
    if (open) {
      setMounted(true);
      const frame = requestAnimationFrame(() => setAtOpen(true));
      return () => cancelAnimationFrame(frame);
    }
    setAtOpen(false);
    const timer = window.setTimeout(() => setMounted(false), CLOSE_MS);
    return () => window.clearTimeout(timer);
  }, [open]);

  useEffect(() => {
    if (!atOpen) return;
    setQuery('');
    setCursor(0);
    inputRef.current?.focus();
  }, [atOpen]);

  useEffect(() => setCursor(0), [query]);

  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
      } else if (event.key === 'ArrowDown') {
        event.preventDefault();
        setCursor((n) => Math.min(n + 1, Math.max(hits.length - 1, 0)));
      } else if (event.key === 'ArrowUp') {
        event.preventDefault();
        setCursor((n) => Math.max(n - 1, 0));
      } else if (event.key === 'Enter' && hits[cursor]) {
        event.preventDefault();
        navigate(hits[cursor].route, hits[cursor].anchor);
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, hits, cursor, onClose]);

  useEffect(() => {
    const active = listRef.current?.querySelector<HTMLElement>('[data-active="true"]');
    active?.scrollIntoView({ block: 'nearest' });
  }, [cursor, hits.length]);

  if (!mounted) return null;

  return (
    <div className="overlay" data-open={atOpen} onClick={onClose}>
      <div className="dialog" onClick={(event) => event.stopPropagation()}>
        <div className="dialog-input-row">
          <SearchIcon size={17} />
          <input
            ref={inputRef}
            value={query}
            placeholder={ui.search.placeholder}
            onChange={(event) => setQuery(event.target.value)}
            aria-label={ui.search.aria}
          />
          <button className="icon-btn" type="button" onClick={onClose} aria-label={ui.search.close}>
            <Close size={16} />
          </button>
        </div>

        <div className="results" ref={listRef}>
          {hits.length === 0 ? (
            <div className="empty">
              {query.trim() ? ui.search.noHit(query.trim()) : ui.search.empty}
            </div>
          ) : (
            hits.map((hit, i) => (
              <a
                key={`${hit.route}#${hit.anchor ?? ''}`}
                className="result"
                href={routeHref(hit.route, hit.anchor)}
                data-active={i === cursor}
                onClick={onClose}
              >
                <div>
                  <span className="r-title">{hit.title}</span>
                  <span className="r-crumb">{groupLabel(lang, hit.groupKey, hit.groupTitle)}</span>
                </div>
                <div className="r-snip">
                  {markSegments(hit.snippet, terms).map((seg, n) =>
                    seg.hit ? <mark key={n}>{seg.text}</mark> : <span key={n}>{seg.text}</span>,
                  )}
                </div>
              </a>
            ))
          )}
        </div>

        <div className="dialog-foot">
          <span>
            <span className="kbd">↑</span> <span className="kbd">↓</span> {ui.search.select}
          </span>
          <span>
            <span className="kbd">Enter</span> {ui.search.open}
          </span>
          <span>
            <span className="kbd">Esc</span> {ui.search.dismiss}
          </span>
          <span>
            <span className="kbd">/</span> {ui.search.slashHint}
          </span>
        </div>
      </div>
    </div>
  );
}
