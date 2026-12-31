/**
 * 动效支撑。
 *
 * 只做两件事：判断系统是否要求减弱动效，以及把首页区块送进视口一次。
 * 隐藏态写在 `styles.css` 的 `prefers-reduced-motion: no-preference` 分支里，
 * 减弱动效时那些 `opacity: 0` 根本不生效；这里再提前把 `data-shown` 补上，
 * 保证「没有观察器工作」与「不需要观察器」在结果上一致。
 *
 * 观察器命中即 unobserve：往回滚不重播，滚动路径上不会反复出现同一段动画。
 */
import { useEffect, type RefObject } from 'react';

export function prefersReducedMotion(): boolean {
  return window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
}

/**
 * 揭示 `root` 内所有 `[data-reveal]` 元素。
 *
 * @param root 首页容器引用
 */
export function useReveal(root: RefObject<HTMLElement>): void {
  useEffect(() => {
    const host = root.current;
    if (!host) return;
    const targets = Array.from(host.querySelectorAll<HTMLElement>('[data-reveal]'));
    if (targets.length === 0) return;

    const show = (el: HTMLElement) => {
      el.dataset.shown = 'true';
    };

    if (prefersReducedMotion() || typeof IntersectionObserver === 'undefined') {
      targets.forEach(show);
      return;
    }

    // 负的下边距让元素真正常进来一点才触发，避免擦到边就动。
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (!entry.isIntersecting) continue;
          show(entry.target as HTMLElement);
          observer.unobserve(entry.target);
        }
      },
      { threshold: 0, rootMargin: '0px 0px -12% 0px' },
    );

    targets.forEach((el) => observer.observe(el));
    return () => observer.disconnect();
  }, [root]);
}
