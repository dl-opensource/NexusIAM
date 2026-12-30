import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button, Modal, Segmented, Select, Space, Typography } from 'antd';
import type { TableColumnsType } from 'antd';
import { inboxApi, type InboxMessage, type InboxQuery } from '@/api/inbox';
import { DataTable } from '@/components/DataTable';
import { ConfirmAction, Hint, StatusTag, Toolbar } from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { useSession } from '@/store/session';
import { toastSuccess } from '@/store/feedback';
import { formatTime } from '@/utils/format';
import { resolveMessageLink } from '@/utils/messageLink';

const CATEGORY_LABELS: Record<string, string> = {
  SYSTEM: '系统',
  SECURITY: '安全',
  APPROVAL: '审批',
  NOTIFY: '通知',
};

const LEVEL_LABELS: Record<string, { text: string; color?: string }> = {
  INFO: { text: '通知', color: 'default' },
  SUCCESS: { text: '成功', color: 'success' },
  WARN: { text: '警告', color: 'warning' },
  ERROR: { text: '错误', color: 'error' },
};

/** 站内信中心：分类与已读筛选、单条已读、全部已读、清空已读。 */
export function MessagesTab() {
  const navigate = useNavigate();
  const { hasPermission } = useSession();
  const [categories, setCategories] = useState<string[]>([]);
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [detail, setDetail] = useState<InboxMessage | null>(null);

  const table = usePagedTable<InboxMessage, InboxQuery>((query) => inboxApi.messages(query), {
    pageSize: 10,
    query: { unread: false },
  });

  useEffect(() => {
    inboxApi.categories().then((list) => setCategories(list ?? [])).catch(() => setCategories([]));
  }, []);

  const openDetail = async (record: InboxMessage) => {
    setDetail(record);
    if (!record.readFlag) {
      await inboxApi.markRead(record.id);
      await table.reload();
    }
  };

  /**
   * 「前往处理」跟概览页用同一套归位规则。
   *
   * <p>之前这里是 {@code href={detail.linkUrl} target="_blank"}：后端治理模块拼的是
   * 「列表路径 + 记录 ID」（如 /governance/approval-tasks/123），路由表里没有 :id 段，
   * 照原样开新窗口只会整页刷新后落到未找到页面。归位不了的（非 http(s) 又不是站内路径）
   * 不给按钮，比一个点开就 404 的按钮好。</p>
   */
  const detailLink = detail?.linkUrl ? resolveMessageLink(detail.linkUrl, hasPermission) : null;

  const columns: TableColumnsType<InboxMessage> = [
    {
      title: '标题',
      dataIndex: 'title',
      render: (value: string, record) => (
        <Space size={6} align="start">
          {record.readFlag ? null : (
            <span style={{ width: 6, height: 6, background: 'var(--nx-black)', flexShrink: 0, marginTop: 6 }} />
          )}
          <Typography.Link
            onClick={() => void openDetail(record)}
            style={{ fontWeight: record.readFlag ? 400 : 600, fontSize: 13 }}
          >
            {value || '(无标题)'}
          </Typography.Link>
        </Space>
      ),
    },
    {
      title: '分类',
      dataIndex: 'category',
      width: 90,
      render: (value: string) => <Hint>{CATEGORY_LABELS[value] ?? value ?? '-'}</Hint>,
    },
    { title: '级别', dataIndex: 'level', width: 90, render: (value: string) => <StatusTag value={value} map={LEVEL_LABELS} /> },
    { title: '时间', dataIndex: 'createdAt', width: 170, render: (value: string) => formatTime(value) },
    {
      title: '操作',
      key: 'action',
      width: 130,
      render: (_, record) => (
        <Space size={0}>
          {record.readFlag ? null : (
            <Button
              type="link"
              size="small"
              onClick={async () => {
                await inboxApi.markRead(record.id);
                await table.reload();
              }}
            >
              标记已读
            </Button>
          )}
          <ConfirmAction
            title="删除这条消息？"
            onConfirm={async () => {
              await inboxApi.remove(record.id);
              toastSuccess('已删除');
              await table.reload();
            }}
          >
            删除
          </ConfirmAction>
        </Space>
      ),
    },
  ];

  return (
    <div>
      <Toolbar>
        <Select
          size="small"
          allowClear
          style={{ width: 140 }}
          placeholder="全部分类"
          value={table.query.category}
          options={(categories.length > 0 ? categories : Object.keys(CATEGORY_LABELS)).map((code) => ({
            value: code,
            label: CATEGORY_LABELS[code] ?? code,
          }))}
          onChange={(value?: string) => table.setQuery({ category: value })}
        />
        <Segmented
          size="small"
          value={unreadOnly ? 'unread' : 'all'}
          options={[
            { label: '全部', value: 'all' },
            { label: '仅未读', value: 'unread' },
          ]}
          onChange={(value) => {
            const next = value === 'unread';
            setUnreadOnly(next);
            table.setQuery({ unread: next });
          }}
        />
        <div className="nx-toolbar-spacer" />
        <Button
          size="small"
          onClick={async () => {
            const count = await inboxApi.markAllRead(table.query.category);
            toastSuccess(`已将 ${count ?? 0} 条消息标记为已读`);
            await table.reload();
          }}
        >
          全部标记已读
        </Button>
        <ConfirmAction
          type="default"
          title="清空所有已读消息？"
          description="未读消息会保留"
          onConfirm={async () => {
            const count = await inboxApi.clearRead();
            toastSuccess(`已清空 ${count ?? 0} 条`);
            await table.reload();
          }}
        >
          清空已读
        </ConfirmAction>
      </Toolbar>

      <DataTable<InboxMessage> columns={columns} source={table} />

      <Modal
        open={detail !== null}
        title={detail?.title || '(无标题)'}
        footer={
          <Space>
            {detailLink ? (
              detailLink.external ? (
                <Button size="small" href={detailLink.href} target="_blank" rel="noreferrer">
                  前往处理
                </Button>
              ) : (
                <Button
                  size="small"
                  onClick={() => {
                    setDetail(null);
                    navigate(detailLink.href);
                  }}
                >
                  前往处理
                </Button>
              )
            ) : null}
            <Button size="small" type="primary" onClick={() => setDetail(null)}>
              关闭
            </Button>
          </Space>
        }
        onCancel={() => setDetail(null)}
      >
        <Space orientation="vertical" size={10} style={{ width: '100%' }}>
          <Space size={8}>
            <StatusTag value={detail?.level} map={LEVEL_LABELS} />
            <Hint>{CATEGORY_LABELS[detail?.category ?? ''] ?? detail?.category}</Hint>
            <Hint>{detail ? formatTime(detail.createdAt) : ''}</Hint>
          </Space>
          <Typography.Paragraph style={{ margin: 0, whiteSpace: 'pre-wrap', fontSize: 13 }}>
            {detail?.content || '(无正文)'}
          </Typography.Paragraph>
        </Space>
      </Modal>
    </div>
  );
}
