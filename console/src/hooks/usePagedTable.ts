import { useCallback, useEffect, useRef, useState } from 'react';
import { emptyPage, reasonOf, type PageQuery, type PageResult } from '@/api/client';

export type PagedFetcher<T, Q> = (query: Q & PageQuery) => Promise<PageResult<T>>;

interface UsePagedTableOptions<Q> {
  query?: Q;
  pageNum?: number;
  pageSize?: number;
  /**
   * 置真时**首次**不自动加载，等调用方显式 reload / resetQuery。
   *
   * 只压制首次：此后筛选条件或页码变化仍由本 hook 自己重拉。若每次都不拉，
   * manual 表格的分页点击后无响应 —— {@code pagination.onChange} 只改 pageNum，
   * 页码高亮跳到第 2 页而数据还停在第 1 页。
   *
   * 因此调用方为「父级 id 变化」写的 effect 只能依赖那个 id，**不能把 reload 放进依赖**：
   * reload 的引用会随 query/页码变化，放进去就和 hook 自己的重拉撞成两次请求。
   */
  manual?: boolean;
}

/**
 * 分页表格的统一数据源。
 *
 * fetcher 用 ref 持有，所以调用方传内联箭头函数也不会触发重复请求 —— 依赖只有
 * query 与分页参数。查询条件变化时页码自动回到第 1 页，这是分页表格最容易漏的一处。
 */
export function usePagedTable<T, Q extends object = Record<string, never>>(
  fetcher: PagedFetcher<T, Q>,
  options: UsePagedTableOptions<Q> = {},
) {
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  const [query, setQueryState] = useState<Q>((options.query ?? {}) as Q);
  const [pageNum, setPageNum] = useState(options.pageNum ?? 1);
  const [pageSize, setPageSize] = useState(options.pageSize ?? 20);
  const [result, setResult] = useState<PageResult<T>>(emptyPage<T>());
  const [loading, setLoading] = useState(false);
  /**
   * 本次加载失败的原因；null = 没有失败。
   *
   * <p>失败时 records 仍然是空数组，所以少了这个字段，表格就只能把「无权限 / 接口失败」
   * 画成「暂无数据」，掩盖真实失败（见 {@code api/client.ts} 的 reasonOf）。
   * 消费方见 {@code DataTable} 的三态空态。</p>
   */
  const [error, setError] = useState<string | null>(null);
  const requestId = useRef(0);
  const skippedManualInitial = useRef(false);

  const load = useCallback(async () => {
    const current = ++requestId.current;
    setLoading(true);
    // 上一次的原因必须在发出请求时清除，否则重试途中还在告诉用户「读取失败」
    setError(null);
    try {
      const page = await fetcherRef.current({ ...query, pageNum, pageSize });
      // 快速切换筛选条件时，晚发出的请求可能先返回，用序号丢弃过期结果
      if (current === requestId.current) {
        setResult(page ?? emptyPage<T>());
      }
    } catch (cause) {
      if (current === requestId.current) {
        setResult(emptyPage<T>());
        setError(reasonOf(cause));
      }
    } finally {
      if (current === requestId.current) {
        setLoading(false);
      }
    }
  }, [query, pageNum, pageSize]);

  useEffect(() => {
    if (options.manual && !skippedManualInitial.current) {
      skippedManualInitial.current = true;
      return;
    }
    void load();
    // options.manual 只在首次渲染时有意义，不进依赖以免反复重跑
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [load]);

  const setQuery = useCallback((patch: Partial<Q>) => {
    setQueryState((previous) => ({ ...previous, ...patch }));
    setPageNum(1);
  }, []);

  const resetQuery = useCallback((next?: Q) => {
    setQueryState((next ?? {}) as Q);
    setPageNum(1);
  }, []);

  return {
    records: result.records,
    total: result.total,
    loading,
    error,
    query,
    setQuery,
    resetQuery,
    reload: load,
    pageNum,
    pageSize,
    pagination: {
      current: pageNum,
      pageSize,
      total: result.total,
      showSizeChanger: true,
      showQuickJumper: true,
      pageSizeOptions: ['10', '20', '50', '100'],
      showTotal: (total: number) => `共 ${total} 条`,
      onChange: (nextPage: number, nextSize: number) => {
        setPageNum(nextSize !== pageSize ? 1 : nextPage);
        setPageSize(nextSize);
      },
    },
  };
}
