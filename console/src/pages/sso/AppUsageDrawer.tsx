import { useCallback, useEffect, useRef, useState } from 'react';
import { Button, Drawer, Select, Space, type TableColumnsType } from 'antd';
import { DownloadOutlined } from '@ant-design/icons';
import { get, reasonOf } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { Hint, MetricGrid, SectionPanel, type MetricItem } from '@/components/ui';
import { downloadFile } from '@/utils/download';

/** com.nexusiam.app.vo.AppUsageVO.DailyPoint */
interface DailyPoint {
  date: string;
  count?: number | null;
}

/** com.nexusiam.app.vo.AppUsageVO */
interface AppUsage {
  appId?: number;
  code?: string;
  name?: string;
  clientId?: string;
  protocol?: string;
  days?: number;
  from?: string;
  rateLimitRpm?: number | null;
  rateLimitUsed?: number | null;
  totalEvents?: number | null;
  byEventType?: Record<string, number> | null;
  byResult?: Record<string, number> | null;
  daily?: DailyPoint[] | null;
}

/** 只需要这三样就能拉用量与导出，不必等详情接口回来 */
export interface AppUsageTarget {
  id: number;
  code?: string;
  name?: string;
}

/** 与 AppService.USAGE_DAYS_MAX 一致。再长就是拿审计大表跨月聚合，app_id 上没有独立索引 */
const WINDOW_OPTIONS = [
  { label: '近 7 天', value: 7 },
  { label: '近 14 天', value: 14 },
  { label: '近 30 天', value: 30 },
  { label: '近 90 天', value: 90 },
];

const COUNT_COLUMNS: TableColumnsType<{ key: string; count: number }> = [
  { title: '取值', dataIndex: 'key', width: 260 },
  {
    title: '次数',
    dataIndex: 'count',
    width: 120,
    render: (value: number) => <span style={{ fontVariantNumeric: 'tabular-nums' }}>{value}</span>,
  },
];

function entriesOf(map?: Record<string, number> | null): Array<{ key: string; count: number }> {
  return Object.entries(map ?? {}).map(([key, count]) => ({ key, count: Number(count) || 0 }));
}

/**
 * 单个应用的用量抽屉：限流额度与当前窗口计数 + 窗口内归属本应用的审计事件聚合。
 *
 * <p>数据源是审计流水而不是令牌台账：{@code nxi_oidc_token_record} 只为 OIDC 系协议写行，
 * SAML / CAS / JWT / 反向代理应用在那里一行都没有，用台账会让这些应用的用量恒为 0。
 * 代价是「事件数」不等于「令牌数」——一次登录可能写下好几条事件，所以标题写的是事件。</p>
 *
 * <p>「每分钟上限」为 0 时显示<b>不限</b>而不是 0：0 是 {@code AppService.rateLimitRpmOf}
 * 的「没配额」哨兵值，画成 0 会让管理员以为这个应用已经被限死。当前窗口计数同理 ——
 * 不限时后端一次 Redis 都不查，那个 0 是「没统计」而不是「没有请求」。</p>
 */
export function AppUsageDrawer({ target, onClose }: { target: AppUsageTarget | null; onClose: () => void }) {
  const [days, setDays] = useState(7);
  const [usage, setUsage] = useState<AppUsage | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [nonce, setNonce] = useState(0);
  // 切换窗口或重试会让两个请求同时进行，较晚返回的旧响应不能覆盖新窗口的结果
  const latest = useRef(0);
  const appId = target?.id ?? null;

  const reload = useCallback(() => setNonce((value) => value + 1), []);

  useEffect(() => {
    if (appId === null) {
      return;
    }
    const seq = ++latest.current;
    setLoading(true);
    setError(null);
    get<AppUsage>(`/api/v1/apps/${appId}/usage`, { days }, { silent: true }).then(
      (data) => {
        if (seq !== latest.current) {
          return;
        }
        setUsage(data ?? null);
        setLoading(false);
      },
      (cause: unknown) => {
        if (seq !== latest.current) {
          return;
        }
        // 失败态必须与「这个应用真的没有事件」分得开：前者摊出原因加重试，后者才是 0
        setUsage(null);
        setError(reasonOf(cause));
        setLoading(false);
      },
    );
  }, [appId, days, nonce]);

  const exportCsv = async () => {
    if (appId === null) {
      return;
    }
    setExporting(true);
    try {
      // 该端点返回 text/csv 而不是 R<T> 信封，必须走 blob
      await downloadFile(`/api/v1/apps/${appId}/usage/export`, { days }, `app-usage-${target?.code ?? appId}.csv`);
    } catch {
      // 拦截器已提示（downloadFile 内部也会把 JSON 错误体转成提示）
    } finally {
      setExporting(false);
    }
  };

  const limited = (usage?.rateLimitRpm ?? 0) > 0;
  const metrics: MetricItem[] = [
    { label: '窗口内事件数', value: usage ? (usage.totalEvents ?? 0) : null },
    {
      label: '每分钟请求上限',
      value: usage ? (limited ? usage.rateLimitRpm : '不限') : null,
      hint: limited ? '仅统计协议端点：令牌 / 内省 / 吊销 / 授权 / 设备码' : '未配额，租户级配额仍然生效',
    },
    {
      label: '当前分钟已用',
      value: usage ? (limited ? (usage.rateLimitUsed ?? 0) : '未统计') : null,
      tone: limited && (usage?.rateLimitUsed ?? 0) >= (usage?.rateLimitRpm ?? 0) ? 'danger' : undefined,
    },
    { label: '统计窗口', value: usage ? `${usage.days ?? days} 天` : null, hint: usage?.from ? `自 ${usage.from}` : undefined },
  ];

  const daily = usage?.daily ?? [];
  const peak = daily.reduce((max, point) => Math.max(max, Number(point.count) || 0), 0);

  return (
    <Drawer
      title={target?.name ? `用量 · ${target.name}` : '应用用量'}
      size={720}
      open={target !== null}
      onClose={onClose}
      destroyOnHidden
      extra={
        <Space size={8}>
          <Select
            style={{ width: 120 }}
            options={WINDOW_OPTIONS}
            value={days}
            onChange={setDays}
            aria-label="统计窗口"
          />
          <Button
            icon={<DownloadOutlined />}
            loading={exporting}
            disabled={error !== null}
            onClick={() => void exportCsv()}
          >
            导出 CSV
          </Button>
        </Space>
      }
    >
      {error ? (
        <div className="nx-empty">
          <div>用量读取失败：{error}</div>
          <Button size="small" style={{ marginTop: 8 }} onClick={reload}>
            重试
          </Button>
        </div>
      ) : (
        <>
          <MetricGrid items={metrics} minWidth={160} />
          <SectionPanel title="按天分布" description="窗口内归属本应用的审计事件数，含今天（今天还没过完）">
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
              <thead>
                <tr>
                  <th scope="col" style={{ textAlign: 'left', padding: '4px 0', color: 'var(--nx-muted)', fontWeight: 400 }}>
                    日期
                  </th>
                  <th scope="col" style={{ textAlign: 'left', padding: '4px 8px', color: 'var(--nx-muted)', fontWeight: 400 }}>
                    相对量
                  </th>
                  <th scope="col" style={{ textAlign: 'right', padding: '4px 0', color: 'var(--nx-muted)', fontWeight: 400 }}>
                    事件数
                  </th>
                </tr>
              </thead>
              <tbody>
                {daily.length === 0 ? (
                  <tr>
                    <td colSpan={3} style={{ padding: '8px 0', color: 'var(--nx-muted)' }}>
                      {loading ? '加载中…' : '暂无数据'}
                    </td>
                  </tr>
                ) : (
                  daily.map((point) => {
                    const count = Number(point.count) || 0;
                    return (
                      <tr key={point.date}>
                        <td style={{ padding: '3px 0', whiteSpace: 'nowrap', fontVariantNumeric: 'tabular-nums' }}>
                          {point.date}
                        </td>
                        <td style={{ padding: '3px 8px', width: '100%' }}>
                          {/* 纯装饰：数字就在右边一列，读屏软件不需要再听一遍条形 */}
                          <div
                            aria-hidden
                            style={{
                              height: 8,
                              width: peak > 0 ? `${Math.max((count / peak) * 100, count > 0 ? 2 : 0)}%` : 0,
                              background: 'var(--nx-primary)',
                              borderRadius: 'var(--nx-radius-sm, 0px)',
                            }}
                          />
                        </td>
                        <td style={{ padding: '3px 0', textAlign: 'right', fontVariantNumeric: 'tabular-nums' }}>
                          {count}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </SectionPanel>
          <SectionPanel title="按事件类型">
            <DataTable<{ key: string; count: number }>
              rowKey="key"
              size="small"
              source={{ records: entriesOf(usage?.byEventType), loading, pagination: false }}
              columns={COUNT_COLUMNS}
            />
          </SectionPanel>
          <SectionPanel title="按结果">
            <DataTable<{ key: string; count: number }>
              rowKey="key"
              size="small"
              source={{ records: entriesOf(usage?.byResult), loading, pagination: false }}
              columns={COUNT_COLUMNS}
            />
            <Hint>
              导出为长表（一行一个「维度 + 取值 + 计数」），Excel 透视表可直接按 dimension 分组。
            </Hint>
          </SectionPanel>
        </>
      )}
    </Drawer>
  );
}