import { useEffect, useState } from 'react';
import { Button, DatePicker, Drawer, Input, Modal, Select, type TableColumnsType } from 'antd';
import type { Dayjs } from 'dayjs';
import { get, post, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { PageContainer } from '@/components/PageContainer';
import { Hint, JsonBlock, KeyValue, MetricGrid, StatusTag, Toolbar, type MetricItem } from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { CHANNEL_TEXT, labelOf, SCENE_TEXT } from '@/pages/notify/channelConfig';
import { formatTime } from '@/utils/format';

interface SendLogRow {
  id: number;
  channel?: string;
  templateCode?: string;
  templateId?: number;
  scene?: string;
  locale?: string;
  recipient?: string;
  recipientName?: string;
  subject?: string;
  contentDigest?: string;
  provider?: string;
  providerMessageId?: string;
  status?: string;
  attemptCount?: number;
  errorCode?: string;
  errorMessage?: string;
  variables?: string;
  relatedEventId?: string;
  sentAt?: string;
  deliveredAt?: string;
  readAt?: string;
  createdAt?: string;
}

interface SendStats {
  byStatus?: Record<string, number>;
  byChannel?: Record<string, number>;
  since?: string;
}

interface LogQuery {
  keyword?: string;
  channel?: string;
  status?: string;
  scene?: string;
  recipient?: string;
  from?: string;
  to?: string;
}

type RangeValue = [Dayjs | null, Dayjs | null] | null;

/** SendLogService 里写死的状态流转：PENDING → SENT → DELIVERED → READ，失败落到 FAILED */
const LOG_STATUS: Record<string, { text: string; color?: string }> = {
  PENDING: { text: '待发送', color: 'warning' },
  SENT: { text: '已发送', color: 'processing' },
  DELIVERED: { text: '已送达', color: 'success' },
  READ: { text: '已读', color: 'success' },
  FAILED: { text: '失败', color: 'error' },
};

const STATUS_OPTIONS = Object.entries(LOG_STATUS).map(([value, item]) => ({ label: item.text, value }));

function prettyJson(raw?: string | null): string {
  if (raw == null || raw.trim() === '') {
    return '';
  }
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

/**
 * 发送日志：没有新增/编辑/删除入口，唯一的「写」是查看完整收件人（POST 但语义是读，后端会留审计）。
 *
 * 收件人由后端脱敏后下发（SendLogService 的读投影），列表与详情拿到的都是掩码值；
 * 要核对具体地址只有一条路：详情抽屉里点「查看完整」，一次只还原当前这一条，并写一条
 * send_log.recipient_revealed 审计。前端不做任何「还原」计算 —— 接口里本来就没有明文。
 *
 * 后端也没有耗时字段，能给出的时间信号是 createdAt / sentAt / deliveredAt / readAt 四个时间点。
 */
export default function MsgSendLogsPage() {
  const [channels, setChannels] = useState<string[]>([]);
  const [scenes, setScenes] = useState<string[]>([]);
  const [draft, setDraft] = useState<LogQuery>({});
  const [range, setRange] = useState<RangeValue>(null);
  const [stats, setStats] = useState<SendStats | null>(null);
  const [nonce, setNonce] = useState(0);
  const [detail, setDetail] = useState<SendLogRow | null>(null);
  /** 本次会话里已经还原过的收件人：键是记录 id。仅驻留内存，刷新后须重新留痕。 */
  const [revealed, setRevealed] = useState<Record<number, string>>({});
  const [revealTarget, setRevealTarget] = useState<SendLogRow | null>(null);
  const [revealReason, setRevealReason] = useState('');
  const [revealing, setRevealing] = useState(false);

  const table = usePagedTable<SendLogRow, LogQuery>(
    (query) => get<PageResult<SendLogRow>>('/api/v1/msg-send-logs', query),
    { pageSize: 20 },
  );

  useEffect(() => {
    // 通道与场景字典挂在 msg-templates 下（template:read），本页只需要 notify:read，
    // 取不到就静默降级：不弹错误提示，下面两个下拉直接不渲染
    void get<string[]>('/api/v1/msg-templates/channels', undefined, { silent: true })
      .then((list) => setChannels(list ?? []))
      .catch(() => setChannels([]));
    void get<string[]>('/api/v1/msg-templates/scenes', undefined, { silent: true })
      .then((list) => setScenes(list ?? []))
      .catch(() => setScenes([]));
  }, []);

  useEffect(() => {
    let alive = true;
    const from = table.query.from;
    get<SendStats>('/api/v1/msg-send-logs/stats', from ? { from } : undefined)
      .then((data) => {
        if (alive) {
          setStats(data ?? null);
        }
      })
      .catch(() => {
        if (alive) {
          setStats(null);
        }
      });
    return () => {
      alive = false;
    };
  }, [table.query.from, nonce]);

  const byStatus: Record<string, number> = stats?.byStatus ?? {};
  const byChannel: Record<string, number> = stats?.byChannel ?? {};
  const count = (status: string): number | null => (stats ? Number(byStatus[status] ?? 0) : null);
  const total = stats ? Object.values(byStatus).reduce((sum, value) => sum + Number(value ?? 0), 0) : null;
  const successTotal =
    total == null
      ? null
      : Number(count('SENT') ?? 0) + Number(count('DELIVERED') ?? 0) + Number(count('READ') ?? 0);
  const successRatio =
    successTotal == null || total == null || total === 0 ? null : successTotal / total;
  const successRate = successRatio == null ? null : `${(successRatio * 100).toFixed(1)}%`;
  const failed = count('FAILED');
  const pending = count('PENDING');

  const metrics: MetricItem[] = [
    { label: '区间总数', value: total, hint: stats?.since ? `自 ${formatTime(stats.since)}` : '默认最近 7 天' },
    { label: '成功率', value: successRate, ratio: successRatio },
    { label: '失败', value: failed, tone: failed != null && failed > 0 ? 'danger' : undefined },
    { label: '待发送', value: pending, tone: pending != null && pending > 0 ? 'warning' : undefined },
    { label: '已发送', value: count('SENT') },
    { label: '已送达', value: count('DELIVERED') },
    { label: '已读', value: count('READ') },
    ...Object.entries(byChannel).map(([channel, value]) => ({
      label: labelOf(channel, CHANNEL_TEXT),
      value: Number(value ?? 0),
    })),
  ];

  const columns: TableColumnsType<SendLogRow> = [
    { title: '时间', dataIndex: 'createdAt', width: 170, render: (value) => formatTime(value == null ? null : String(value)) },
    { title: '通道', dataIndex: 'channel', width: 130, render: (value) => labelOf(value == null ? null : String(value), CHANNEL_TEXT) },
    { title: '业务场景', dataIndex: 'scene', width: 170, render: (value) => labelOf(value == null ? null : String(value), SCENE_TEXT) },
    { title: '模板编码', dataIndex: 'templateCode', width: 230, render: (value) => <span className="nx-mono">{String(value ?? '-')}</span> },
    // 收件人由后端脱敏后下发（a***@example.com / 138****8888），前端原样展示。
    // 不要试图在这里拼回完整地址：接口里本来就没有明文，要还原只能走详情里那次留审计的二次查看
    { title: '收件人', dataIndex: 'recipient', width: 210, render: (value) => <span className="nx-mono">{String(value ?? '-')}</span> },
    { title: '姓名', dataIndex: 'recipientName', width: 120 },
    { title: '标题', dataIndex: 'subject', width: 240 },
    { title: '状态', dataIndex: 'status', width: 100, render: (value) => <StatusTag value={value == null ? null : String(value)} map={LOG_STATUS} /> },
    { title: '尝试次数', dataIndex: 'attemptCount', width: 90 },
    { title: '失败原因', dataIndex: 'errorMessage', width: 260 },
    { title: '服务商', dataIndex: 'provider', width: 120 },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right' as const,
      width: 80,
      render: (_: unknown, record: SendLogRow) => (
        <Button type="link" size="small" onClick={() => setDetail(record)}>
          详情
        </Button>
      ),
    },
  ];

  const applyQuery = () => {
    table.setQuery({
      ...draft,
      from: range?.[0] ? range[0].format('YYYY-MM-DDTHH:mm:ss') : undefined,
      to: range?.[1] ? range[1].format('YYYY-MM-DDTHH:mm:ss') : undefined,
    });
    setNonce((value) => value + 1);
  };

  /**
   * 还原一条记录的完整收件人。
   *
   * 后端每调用一次就写一条审计，所以这里不做任何缓存以外的合并：同一行连点两次会留两条痕迹，
   * 那本就是真相（看了两次）。收起（forget）只是不再显示，不影响已经写下的记录。
   */
  const doReveal = async () => {
    if (!revealTarget) {
      return;
    }
    const id = revealTarget.id;
    setRevealing(true);
    try {
      const recipient = await post<string>(`/api/v1/msg-send-logs/${id}/reveal-recipient`, {
        reason: revealReason.trim() || undefined,
      });
      setRevealed((prev) => ({ ...prev, [id]: recipient }));
      setRevealTarget(null);
      setRevealReason('');
    } catch {
      // 拦截器已经弹过错误提示（403 无权限、404 记录已不在等），这里只负责把弹窗留在原地
    } finally {
      setRevealing(false);
    }
  };

  const forgetRevealed = (id: number) => {
    setRevealed((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });
  };

  return (
    <PageContainer
      title="发送日志"
      description="所有通道发出的消息都会落一条记录，可用于排查验证码未送达等问题；本页只读"
    >
      <div style={{ marginBottom: 16 }}>
        <MetricGrid items={metrics} minWidth={130} />
      </div>

      <Toolbar>
        <Input.Search
          allowClear
          placeholder="标题 / 模板编码"
          style={{ width: 200 }}
          value={draft.keyword ?? ''}
          onChange={(event) => setDraft({ ...draft, keyword: event.target.value })}
          onSearch={() => applyQuery()}
        />
        {channels.length > 0 ? (
          <Select
            allowClear
            placeholder="通道"
            style={{ width: 160 }}
            options={channels.map((code) => ({ label: labelOf(code, CHANNEL_TEXT), value: code }))}
            value={draft.channel}
            onChange={(value) => setDraft({ ...draft, channel: value })}
          />
        ) : null}
        {scenes.length > 0 ? (
          <Select
            allowClear
            placeholder="业务场景"
            style={{ width: 190 }}
            options={scenes.map((code) => ({ label: labelOf(code, SCENE_TEXT), value: code }))}
            value={draft.scene}
            onChange={(value) => setDraft({ ...draft, scene: value })}
          />
        ) : null}
        <Select
          allowClear
          placeholder="状态"
          style={{ width: 130 }}
          options={STATUS_OPTIONS}
          value={draft.status}
          onChange={(value) => setDraft({ ...draft, status: value })}
        />
        <Input
          allowClear
          placeholder="收件人（模糊）"
          style={{ width: 180 }}
          value={draft.recipient ?? ''}
          onChange={(event) => setDraft({ ...draft, recipient: event.target.value })}
          onPressEnter={() => applyQuery()}
        />
        <DatePicker.RangePicker
          showTime
          format="YYYY-MM-DD HH:mm:ss"
          value={range}
          onChange={(value) => setRange(value as RangeValue)}
        />
        <Button type="primary" onClick={() => applyQuery()}>
          查询
        </Button>
        <Button
          onClick={() => {
            setDraft({});
            setRange(null);
            table.resetQuery();
          }}
        >
          重置
        </Button>
        <div style={{ flex: 1 }} />
        <Button onClick={() => setNonce((value) => value + 1)}>刷新统计</Button>
      </Toolbar>

      <DataTable<SendLogRow> source={table} columns={columns} />

      <Drawer title="发送记录详情" size={760} open={detail !== null} onClose={() => setDetail(null)} destroyOnHidden>
        {detail ? (
          <>
            <KeyValue
              columns={2}
              items={[
                { label: '记录 ID', value: detail.id },
                {
                  label: '状态',
                  value: <StatusTag value={detail.status ?? null} map={LOG_STATUS} />,
                },
                { label: '通道', value: labelOf(detail.channel, CHANNEL_TEXT) },
                { label: '业务场景', value: labelOf(detail.scene, SCENE_TEXT) },
                { label: '模板编码', value: detail.templateCode },
                { label: '模板 ID', value: detail.templateId },
                { label: '语言', value: detail.locale },
                {
                  label: '收件人',
                  value: (
                    <span className="nx-mono">
                      {revealed[detail.id] ?? detail.recipient}
                      {revealed[detail.id] ? (
                        <Button type="link" size="small" onClick={() => forgetRevealed(detail.id)}>
                          收起
                        </Button>
                      ) : (
                        <Button type="link" size="small" onClick={() => setRevealTarget(detail)}>
                          查看完整
                        </Button>
                      )}
                    </span>
                  ),
                },
                { label: '收件人姓名', value: detail.recipientName },
                { label: '标题', value: detail.subject },
                { label: '服务商', value: detail.provider },
                { label: '服务商消息 ID', value: detail.providerMessageId },
                { label: '尝试次数', value: detail.attemptCount },
                { label: '错误码', value: detail.errorCode },
                { label: '错误信息', value: detail.errorMessage },
                { label: '关联事件 ID', value: detail.relatedEventId },
                { label: '内容摘要', value: detail.contentDigest },
                { label: '创建时间', value: formatTime(detail.createdAt) },
                { label: '发送时间', value: formatTime(detail.sentAt) },
                { label: '送达时间', value: formatTime(detail.deliveredAt) },
                { label: '阅读时间', value: formatTime(detail.readAt) },
              ]}
            />
            <div style={{ marginTop: 20 }}>
              <Hint>
                收件人已脱敏：邮箱保留首字符与域名（a***@example.com），手机号保留前 3 后 4（138****8888）。
                要核对具体地址时点「查看完整」：一次只还原当前这一条，并写一条审计（谁、何时、哪一条记录、填写的用途），
                因此没有在列表里铺开批量查看
              </Hint>
            </div>
            <div style={{ marginTop: 20 }}>
              <Hint>
                渲染变量 · 验证码与一次性链接（code / loginUrl / resetUrl 等）落库时已掩码为
                ******，避免持 notify:read 的人从日志里读到还有效的登录凭据；空值原样显示，便于判断模板变量有没有渲染出来
              </Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={prettyJson(detail.variables)} maxHeight={260} />
              </div>
            </div>
            <div style={{ marginTop: 20 }}>
              <Hint>原始数据</Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={detail} maxHeight={320} />
              </div>
            </div>
          </>
        ) : null}
      </Drawer>

      {/*
        还原收件人前先停下来问一句「为什么看」，而不是一点就出：这一步会落一条审计，
        而审计里的 reason 是事后判断这次访问是否正当的唯一依据（只记「谁看了」不够）。
        不用 Popconfirm：它不能收输入，而这里需要可选的用途说明。
      */}
      <Modal
        title="查看完整收件人"
        open={revealTarget !== null}
        okText="查看并留审计"
        cancelText="取消"
        confirmLoading={revealing}
        // 用途说明是事后判断这次访问是否正当的唯一依据，写好了却误点遮罩关掉，等于白写
        mask={{ closable: false }}
        onOk={() => void doReveal()}
        onCancel={() => {
          setRevealTarget(null);
          setRevealReason('');
        }}
        destroyOnHidden
      >
        <p style={{ marginTop: 0 }}>
          本次只还原记录 #{revealTarget?.id ?? '-'}（{revealTarget?.templateCode ?? '-'}）的收件人，
          并写入一条审计：谁、何时、哪一条记录、填写的用途。列表与详情的其余部分仍然是脱敏值。
        </p>
        <Input.TextArea
          rows={2}
          maxLength={200}
          showCount
          placeholder="用途说明（可留空）：如「收件人反馈未收到验证码」"
          value={revealReason}
          onChange={(event) => setRevealReason(event.target.value)}
        />
      </Modal>
    </PageContainer>
  );
}
