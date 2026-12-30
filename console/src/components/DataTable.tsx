import type { ReactNode } from 'react';
import { useLayoutEffect, useRef, useState } from 'react';
import { Table, type TablePaginationConfig, type TableProps } from 'antd';
// 仅类型：antd 根入口没有再导出 TableRef，而 ref.nativeElement 是这里唯一能拿到表格根节点的方式
import type { TableRef } from 'antd/es/table';
import { InboxOutlined, WarningOutlined } from '@ant-design/icons';
import { EmptyState, TableSkeleton } from './ui';

/** usePagedTable 返回值中与表格渲染相关的部分；后端不分页的列表直接传 false。 */
export interface DataTableSource<T> {
  records: T[];
  loading: boolean;
  pagination: TablePaginationConfig | false;
  /** 读取失败的原因。缺省（老调用方没传）时退化成原来的两态，不会误报 */
  error?: string | null;
  /** 重试回调，一般直接传 usePagedTable 的 reload */
  onRetry?: () => void;
}

type DataTableProps<T> = Omit<TableProps<T>, 'dataSource' | 'loading' | 'pagination'> & {
  source: DataTableSource<T>;
  /** 空态引导语：告诉管理员这张表本来该有什么、去哪把它建出来 */
  emptyHint?: string;
  /** 空态动作，一般是「新建」按钮 */
  emptyAction?: ReactNode;
};

/**
 * 全站统一的数据表格。
 *
 * 固定三项行为，避免每个页面重复实现：默认 rowKey 是 id、默认横向滚动而不是挤压列、
 * 分页参数直接来自 usePagedTable。
 *
 * 空态分三种：读取失败（显示原因 + 重试）、加载中、确实没有数据。把前两种渲染为「暂无数据」
 * 会误导管理员认为该租户确实没有用户 / 没有审计日志，而实际是 403 或接口失败。
 *
 * <p>首次加载渲染同形骨架而不是「加载中…」：后者在数据到达时会使区域从一行文字突然扩展为
 * 十几行表格，视线被迫重新定位。**翻页与重试仍使用 antd 的遮罩 loading**，此时表中已有数据，
 * 换成骨架会清除用户正在阅读的内容。</p>
 *
 * <p>右侧固定列在窄窗口里会自动解除固定。固定列不跟随横向滚动，宽度一旦逼近表格视口
 * 就把所有数据列盖死 —— 用户页的操作列平铺 9 个按钮时是 456px，而 833px 窗口下表格视口
 * 只有 471px，滚动条也救不回来。解除固定后它变成普通末列，滚过去就能用。</p>
 */
export function DataTable<T extends object>({
  source,
  rowKey = 'id',
  size = 'medium',
  emptyHint,
  emptyAction,
  ...rest
}: DataTableProps<T>) {
  const firstLoad = source.loading && source.records.length === 0 && !source.error;
  const holder = useRef<TableRef>(null);
  const [viewport, setViewport] = useState(0);

  useLayoutEffect(() => {
    const node = holder.current?.nativeElement;
    if (!node) {
      return;
    }
    const observer = new ResizeObserver((entries) => {
      setViewport(Math.round(entries[0].contentRect.width));
    });
    observer.observe(node);
    setViewport(node.clientWidth);
    return () => observer.disconnect();
    // firstLoad 翻转时表格才真正挂载/卸载，observer 需随之重新绑定
  }, [firstLoad]);

  const pinned = (rest.columns ?? []).filter((column) => column.fixed === 'right');
  const pinnedWidth = pinned.reduce(
    (total, column) => total + (typeof column.width === 'number' ? column.width : 160),
    0,
  );
  const unpin = viewport > 0 && pinnedWidth > 0 && viewport - pinnedWidth < 240;
  const columns = unpin
    ? (rest.columns ?? []).map((column) => (column.fixed === 'right' ? { ...column, fixed: undefined } : column))
    : rest.columns;

  if (firstLoad) {
    return <TableSkeleton rows={6} columns={Math.max(3, Math.min(7, rest.columns?.length ?? 5))} />;
  }

  const emptyText = source.error ? (
    <EmptyState icon={<WarningOutlined />} title="数据读取失败" error={source.error} onRetry={source.onRetry} />
  ) : (
    <EmptyState
      icon={<InboxOutlined />}
      title="暂无数据"
      hint={emptyHint}
      action={emptyAction}
      onRetry={source.onRetry}
    />
  );

  return (
    <Table<T>
      ref={holder}
      rowKey={rowKey as TableProps<T>['rowKey']}
      size={size}
      dataSource={source.records}
      loading={source.loading}
      pagination={source.pagination}
      scroll={{ x: 'max-content' }}
      locale={{ emptyText }}
      {...rest}
      columns={columns}
    />
  );
}