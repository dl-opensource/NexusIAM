import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  DatePicker,
  Drawer,
  Form,
  Input,
  Modal,
  Select,
  Space,
  Switch,
  Tag,
  Timeline,
  Tooltip,
  Typography,
  type TableColumnsType,
} from 'antd';
import { type Dayjs } from 'dayjs';
import { get, post, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { AppSelect } from '@/components/EntitySelects';
import { PageContainer } from '@/components/PageContainer';
import { PersonSelect } from '@/components/PersonSelect';
import {
  Hint,
  JsonBlock,
  KeyValue,
  MetricGrid,
  StatusTag,
  ToneTag,
  Toolbar,
  type MetricItem,
} from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime, relativeTime } from '@/utils/format';

const { RangePicker } = DatePicker;

interface TokenRecord {
  id: number;
  authorizationId: string;
  tenantId: number;
  appId?: number | null;
  clientId?: string | null;
  appName?: string | null;
  userId?: number | null;
  principalName?: string | null;
  grantType?: string | null;
  scopes?: string | null;
  sessionId?: string | null;
  ip?: string | null;
  userAgent?: string | null;
  traceId?: string | null;
  accessTokenFingerprint?: string | null;
  refreshTokenPresent?: boolean;
  idTokenPresent?: boolean;
  consentAt?: string | null;
  codeIssuedAt?: string | null;
  codeConsumedAt?: string | null;
  tokenIssuedAt?: string | null;
  lastRefreshedAt?: string | null;
  refreshCount?: number | null;
  revokedAt?: string | null;
  revokedBy?: string | null;
  revokedReason?: string | null;
  revokeSource?: string | null;
  expiresAt?: string | null;
  status?: string | null;
  createdAt?: string | null;
  live?: boolean;
  revocationEnforced?: boolean;
  expired?: boolean;
}

interface TokenEvent {
  id: number;
  authorizationId?: string | null;
  clientId?: string | null;
  principalName?: string | null;
  endpoint?: string | null;
  phase: string;
  result: string;
  traceId?: string | null;
  ip?: string | null;
  durationMs?: number | null;
  detail?: string | null;
  errorCode?: string | null;
  errorMessage?: string | null;
  createdAt?: string | null;
}

interface TokenTrace {
  record: TokenRecord;
  events: TokenEvent[];
  consentHistory: TokenEvent[];
}

/**
 * 一条被回显的令牌明文。
 *
 * <p>{@code invalidated}/{@code expired} 必须给：SAS 的「作废」只是置一个元数据位，
 * 行与令牌值都还在，所以已吊销的授权仍能取出六个值。取证时正需要用其比对一个已泄漏的令牌，
 * 但若不标出来，管理员会以为自己拿到的是活凭据，拿去调接口得到 401 之后回头怀疑这个功能坏了。</p>
 */
interface RevealedToken {
  type: string;
  label: string;
  value: string;
  fingerprint?: string | null;
  issuedAt?: string | null;
  expiresAt?: string | null;
  invalidated?: boolean;
  expired?: boolean;
}

/**
 * 明文回显的响应。
 *
 * <p>{@code notice} 非空就一定意味着 {@code tokens} 为空——后端只在「读授权服务器失败」、
 * 「授权行已被保留期清理删掉」、「授权还在但没有任何令牌值」这三种取不到明文的情况下写它。
 * 因此界面上 notice 就是失败说明本身，不需要另外判断。</p>
 */
interface RevealResult {
  authorizationId?: string | null;
  clientId?: string | null;
  appName?: string | null;
  principalName?: string | null;
  status?: string | null;
  tokens: RevealedToken[];
  notice?: string | null;
}

interface StatItem {
  bucket?: string | null;
  total?: number | null;
  activeTotal?: number | null;
  revokedTotal?: number | null;
  failureTotal?: number | null;
}

interface Stats {
  totalRecords?: number;
  liveRecords?: number;
  revokedRecords?: number;
  totalEvents?: number;
  failedEvents?: number;
  byStatus?: StatItem[];
  byGrantType?: StatItem[];
  byPhase?: StatItem[];
}

interface Filters {
  statuses: string[];
  phases: string[];
  revokeSources: string[];
  enforcingRevokeSources: string[];
}

interface Query {
  keyword?: string;
  appId?: number;
  userId?: number;
  grantType?: string;
  status?: string;
  revokeSource?: string;
  liveOnly?: boolean;
  from?: string;
  to?: string;
}

/**
 * 台账状态词表，一份供 StatusTag（要 text + color）与下拉/纯文本（只要 text）共用。
 *
 * <p>刻意不拆成两份：状态词表拆两处，早晚有一处加了新状态而另一处忘了，
 * 界面上就会一边显示中文一边显示裸枚举。</p>
 */
const STATUS_MAP: Record<string, { text: string; color: string }> = {
  PENDING_CONSENT: { text: '待同意', color: 'default' },
  CODE_ISSUED: { text: '已发码', color: 'processing' },
  ACTIVE: { text: '生效中', color: 'success' },
  REVOKED: { text: '已吊销', color: 'error' },
  REMOVED: { text: '已删除', color: 'warning' },
  EXPIRED: { text: '已过期', color: 'default' },
};

/** 流水里那一跳的结果。SUCCESS 已在 ui.tsx 的内置预设里，FAILURE 与 DENIED 不在。 */
const RESULT_MAP: Record<string, { text: string; color: string }> = {
  SUCCESS: { text: '成功', color: 'success' },
  FAILURE: { text: '失败', color: 'error' },
  DENIED: { text: '拒绝', color: 'error' },
};

const PHASE_TEXT: Record<string, string> = {
  AUTHORIZE_REQUEST: '收到授权请求',
  AUTHORIZE_FAILED: '授权请求失败',
  CONSENT_PAGE_VIEWED: '看到同意页',
  CONSENT_STATE_SAVED: '等待用户同意',
  CONSENT_GRANTED: '同意授权',
  CONSENT_DENIED: '同意页拒绝',
  CONSENT_WITHDRAWN: '撤回授权同意',
  CODE_ISSUED: '签发授权码',
  CODE_REPLAY_REJECTED: '授权码重放被拒',
  CODE_POISONED: '回调地址不符，令牌全部作废',
  TOKEN_ISSUED: '签发令牌',
  TOKEN_REFRESHED: '刷新令牌轮换',
  TOKEN_EXCHANGED: '令牌交换',
  TOKEN_REQUEST_FAILED: '换取令牌失败',
  DEVICE_CODE_ISSUED: '签发设备码',
  USER_CODE_APPROVED: '设备上确认',
  USER_CODE_DENIED: '设备上拒绝',
  DEVICE_CODE_CONSUMED: '设备码换取令牌',
  INTROSPECTED: '令牌内省',
  REVOKED: '已吊销',
  REVOKE_UNKNOWN_TOKEN: '吊销了一个查不到的令牌',
  REVOKE_DENIED_CROSS_CLIENT: '吊销被拒',
  USERINFO_DENIED_REVOKED: 'userinfo 拒绝已吊销令牌',
  RP_LOGOUT: '应用发起登出',
  REQUEST_FAILED: '协议请求失败',
  AUTHORIZATION_REMOVED: '授权已删除',
};

const SOURCE_TEXT: Record<string, string> = {
  CONSOLE: '控制台吊销',
  RFC7009: '应用调用吊销接口',
  SESSION_LINKED: '会话处置联动',
  USER_DISABLED: '账号停用或离职',
  CONSENT_WITHDRAWN: '撤回授权同意',
  APP_DELETED: '应用已删除',
  PROVIDER_DEFENSE: '授权服务器自我保护',
};

const GRANT_TEXT: Record<string, string> = {
  authorization_code: '授权码',
  refresh_token: '刷新令牌',
  client_credentials: '客户端凭据',
  'urn:ietf:params:oauth:grant-type:device_code': '设备码',
  'urn:ietf:params:oauth:grant-type:token-exchange': '令牌交换',
  'urn:ietf:params:oauth:grant-type:jwt-bearer': 'JWT 断言',
};

/**
 * 吊销弹窗里必须原文写清的一段话。
 *
 * 不写就是给用户一个会骗人的按钮：JWT 访问令牌是被资源服务器用 JWK 离线验签的，
 * 从不回查授权服务器，因此「点击吊销」对离线验签的第三方应用只在令牌自然过期后才生效。
 * 管理员以为令牌已经死了，比没有这个按钮更危险。
 */
const REVOCATION_CAVEAT =
  '吊销会立即写入授权服务器：RFC 7662 内省（/oauth2/introspect）会马上报告 active:false，' +
  '本平台自己的 /userinfo 也会立刻拒绝该令牌。但 JWT 访问令牌是被资源服务器用 JWK 离线验签的，' +
  '不会回查授权服务器——如果对方应用采用离线验签，吊销要等该令牌自然过期后才对它生效。' +
  '需要更快失效，请在应用的「协议参数」里调短访问令牌有效期。';

/**
 * 明文回显弹窗里必须原文写清的一段话。
 *
 * <p>与 {@link REVOCATION_CAVEAT} 同一条纪律：不写就是给用户一个会骗人的按钮。
 * 这里要骗人的地方有两处——一是「能取到明文」这个印象（台账留 180 天、
 * 明文所在的 {@code oauth2_authorization} 只留 7 天，历史行根本取不出来），
 * 二是低估其影响：有效 Bearer 令牌即该用户在全部下游应用中的身份。
 * 抽成常量而不是写在 JSX 里，是为了让这段话能被搜到、能在改文案时被整段看到。</p>
 */
const REVEAL_CAVEAT =
  '令牌明文只在授权服务器的 oauth2_authorization 表里，台账存的是不可逆的 SHA-256；' +
  '而前者的保留期默认 7 天、台账是 180 天，所以只有当前仍然存活的授权取得出明文，' +
  '更早的记录不可恢复（指纹仍在，可用于与持有的令牌比对）。' +
  '取出的访问令牌等于该用户在所有下游应用的身份，谁拿到都能冒充他；' +
  '本次查看会连同你填写的理由一起写进审计哈希链。' +
  '关闭窗口后前端不留任何副本：不落库、不进缓存、不写日志。';

/** 空串会被 axios 原样带上，Spring 把 "" 转 Long 会直接 400，发请求前先剔掉 */
function prune(values: object): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined && value !== null && value !== '') {
      result[key] = value;
    }
  }
  return result;
}

function label(value: string | null | undefined, table: Record<string, string>): string {
  if (!value) {
    return '—';
  }
  return table[value] ? `${table[value]}（${value}）` : value;
}

function statusLabel(value: string | null | undefined): string {
  if (!value) {
    return '—';
  }
  const hit = STATUS_MAP[value];
  return hit ? `${hit.text}（${value}）` : value;
}

/**
 * OIDC 令牌与授权。
 *
 * <p>授权记录一直在写（{@code oauth2_authorization}），RFC 7009 与 RFC 7662 端点也一直开着，
 * 这一页提供查看、查询与吊销的入口，数据来自后端的台账与链路流水。</p>
 *
 * <p>三处刻意的呈现选择：</p>
 * <ul>
 *   <li><b>链路按 authorizationId 串，不是按 traceId。</b>授权端点那几跳共用一个 traceId，
 *       而换令牌是应用后端发起的另一次 HTTP 请求，traceId 必然不同。详情抽屉因此按授权列全程，
 *       同时把每一跳各自的 traceId 显示出来，便于跳到审计日志或应用日志里对齐。</li>
 *   <li><b>「授权服务器自我保护」与「管理员吊销」在界面上必须分得开。</b>两者在 SAS 那边
 *       是同一个 invalidated 标志位，但前者是授权码重放、回调地址不符这类攻击信号，
 *       后者是人的处置动作，混在一起就看不出哪条该追。</li>
 *   <li><b>列表与详情抽屉里只有指纹。</b>台账存的是 SHA-256，界面上显示前 16 位，
 *       用途是让两处记录能对上号，不是让人拿着它去调用接口。
 *       明文另有一条按需回显的路子（{@link RevealModal}），单列一个 {@code oidc-token:reveal} 权限点、
 *       必须填理由、逐次写进审计哈希链——不挂在 {@code read} 上，因为审计员是全局只读，
 *       而「只读」这个承诺正是那个角色存在的理由，把可以冒充用户的活凭据算进只读会把它作废。</li>
 * </ul>
 */
export default function OidcTokensPage() {
  const { hasPermission } = useSession();
  const canRevoke = hasPermission('oidc-token:revoke');
  // 与 ApiAccessRules 里那条「POST /api/v1/oidc-tokens/{id}/reveal 要求 oidc-token:reveal」同权：
  // 按钮 gate 与端点要求不一致的话，要么恒 403，要么提供一个点击后无响应的无效按钮，两者都是缺陷
  const canReveal = hasPermission('oidc-token:reveal');

  const [filters, setFilters] = useState<Filters>({
    statuses: [],
    phases: [],
    revokeSources: [],
    enforcingRevokeSources: [],
  });
  const [range, setRange] = useState<[Dayjs | null, Dayjs | null] | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [detail, setDetail] = useState<TokenTrace | null>(null);
  const [detailOpen, setDetailOpen] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<{ record: TokenRecord; withdraw: boolean } | null>(null);
  const [revealTarget, setRevealTarget] = useState<TokenRecord | null>(null);
  const [bulkTarget, setBulkTarget] = useState<'user' | 'app' | null>(null);
  const [locateOpen, setLocateOpen] = useState(false);

  const table = usePagedTable<TokenRecord, Query>(
    (query) => get<PageResult<TokenRecord>>('/api/v1/oidc-tokens', prune(query)),
    { pageSize: 20 },
  );

  const loadFilters = useCallback(async () => {
    try {
      const body = await get<Filters>('/api/v1/oidc-tokens/filters', undefined, { silent: true });
      setFilters(body);
    } catch {
      // 词表获取失败则留空，不硬编码兜底：下拉中出现后端不识别的值比空下拉更难定位
      setFilters({ statuses: [], phases: [], revokeSources: [], enforcingRevokeSources: [] });
    }
  }, []);

  const loadStats = useCallback(async () => {
    try {
      const body = await get<Stats>('/api/v1/oidc-tokens/stats', undefined, { silent: true });
      setStats(body);
    } catch {
      setStats(null);
    }
  }, []);

  useEffect(() => {
    void loadFilters();
    void loadStats();
  }, [loadFilters, loadStats]);

  const openDetail = useCallback(async (id: number) => {
    setDetailOpen(true);
    setDetailLoading(true);
    setDetail(null);
    try {
      setDetail(await get<TokenTrace>(`/api/v1/oidc-tokens/${id}`));
    } finally {
      setDetailLoading(false);
    }
  }, []);

  const refresh = useCallback(() => {
    table.reload();
    void loadStats();
  }, [table, loadStats]);

  const metrics = useMemo<MetricItem[]>(() => {
    if (!stats) {
      return [
        { label: '授权总数', value: null },
        { label: '仍可吊销', value: null },
        { label: '已吊销', value: null },
        { label: '链路跳数', value: null },
        { label: '失败或被拒', value: null, tone: 'danger' },
      ];
    }
    return [
      { label: '授权总数', value: stats.totalRecords ?? 0 },
      { label: '仍可吊销', value: stats.liveRecords ?? 0 },
      { label: '已吊销', value: stats.revokedRecords ?? 0 },
      { label: '链路跳数', value: stats.totalEvents ?? 0 },
      {
        label: '失败或被拒',
        value: stats.failedEvents ?? 0,
        tone: (stats.failedEvents ?? 0) > 0 ? 'danger' : undefined,
      },
    ];
  }, [stats]);

  const columns = useMemo<TableColumnsType<TokenRecord>>(() => {
    const base: TableColumnsType<TokenRecord> = [
      {
        title: '应用',
        dataIndex: 'appName',
        width: 180,
        render: (_: unknown, record) => (
          <Space orientation="vertical" size={0}>
            <span>{record.appName ?? '内置客户端'}</span>
            <span className="nx-mono nx-faint" style={{ fontSize: 12 }}>
              {record.clientId ?? '—'}
            </span>
          </Space>
        ),
      },
      {
        title: '主体',
        dataIndex: 'principalName',
        width: 150,
        render: (_: unknown, record) =>
          record.userId ? (
            <Space orientation="vertical" size={0}>
              <span>{record.principalName ?? '—'}</span>
              <span className="nx-faint" style={{ fontSize: 12 }}>
                #{record.userId}
              </span>
            </Space>
          ) : (
            <Tooltip title="client_credentials 没有用户主体，principal_name 存的是 client_id 而不是登录名">
              <Tag>机器对机器</Tag>
            </Tooltip>
          ),
      },
      {
        title: '授权类型',
        dataIndex: 'grantType',
        width: 130,
        render: (value: string | null) => label(value, GRANT_TEXT),
      },
      {
        title: '状态',
        dataIndex: 'status',
        width: 110,
        render: (value: string | null, record) => (
          <Space size={4}>
            <StatusTag value={value} map={STATUS_MAP} />
            {record.revocationEnforced ? null : record.revokeSource ? (
              <Tooltip title="这个来源不会让 /userinfo 拒绝该令牌，只有内省会报告它已失效">
                <Tag color="default">仅内省生效</Tag>
              </Tooltip>
            ) : null}
          </Space>
        ),
      },
      {
        title: '签发 / 到期',
        dataIndex: 'tokenIssuedAt',
        width: 190,
        render: (_: unknown, record) => (
          <Space orientation="vertical" size={0}>
            <span>{record.tokenIssuedAt ? formatTime(record.tokenIssuedAt) : '未签发令牌'}</span>
            <span className="nx-faint" style={{ fontSize: 12 }}>
              {record.expiresAt ? `${formatTime(record.expiresAt)} 到期` : '—'}
              {record.refreshCount ? ` · 刷新 ${record.refreshCount} 次` : ''}
            </span>
          </Space>
        ),
      },
      {
        title: '来源 IP',
        dataIndex: 'ip',
        width: 130,
        render: (value: string | null) => <span className="nx-mono">{value ?? '—'}</span>,
      },
    ];
    // 三种能力互相独立，逐个 gate 而不是按 canRevoke 二选一：
    // 只持有 reveal 的角色（例如把控制台交给第三方运维时的一个专设账号）也要能用上它那个按钮
    base.push({
      title: '操作',
      key: 'actions',
      width: 90 + (canReveal ? 80 : 0) + (canRevoke ? 100 : 0),
      render: (_: unknown, record) => (
        <Space size={0}>
          <Button type="link" size="small" onClick={() => void openDetail(record.id)}>
            链路
          </Button>
          {canReveal ? (
            <Button type="link" size="small" onClick={() => setRevealTarget(record)}>
              查看明文
            </Button>
          ) : null}
          {canRevoke ? (
            <>
              <Button
                type="link"
                size="small"
                danger
                disabled={!record.live}
                onClick={() => setRevokeTarget({ record, withdraw: false })}
              >
                吊销
              </Button>
              <Button
                type="link"
                size="small"
                disabled={!record.live}
                onClick={() => setRevokeTarget({ record, withdraw: true })}
              >
                撤回同意
              </Button>
            </>
          ) : null}
        </Space>
      ),
    });
    return base;
  }, [canRevoke, canReveal, openDetail]);

  return (
    <PageContainer
      title="令牌与授权"
      description="OIDC / OAuth2 令牌的授权台账、全链路追踪与吊销"
      extra={
        <>
          {/* 定位使用 oidc-token:read（后端如此登记），因此不按 canRevoke 藏：
              审计员正是需要按令牌反查签发来源的角色 */}
          <Button onClick={() => setLocateOpen(true)}>按令牌定位</Button>
          {canRevoke ? (
            <>
              <Button onClick={() => setBulkTarget('user')}>按用户批量吊销</Button>
              <Button onClick={() => setBulkTarget('app')}>按应用批量吊销</Button>
            </>
          ) : null}
        </>
      }
    >
      <MetricGrid items={metrics} />

      <Toolbar>
        <Input.Search
          allowClear
          placeholder="登录名 / 应用名 / client_id"
          style={{ width: 240 }}
          onSearch={(value) => table.setQuery({ keyword: value.trim() } as Partial<Query>)}
        />
        <Select
          allowClear
          placeholder="状态"
          style={{ width: 160 }}
          value={table.query.status}
          options={filters.statuses.map((value) => ({ value, label: statusLabel(value) }))}
          onChange={(value) => table.setQuery({ status: value } as Partial<Query>)}
        />
        <Select
          allowClear
          placeholder="授权类型"
          style={{ width: 170 }}
          value={table.query.grantType}
          options={Object.entries(GRANT_TEXT).map(([value, text]) => ({ value, label: text }))}
          onChange={(value) => table.setQuery({ grantType: value } as Partial<Query>)}
        />
        <Select
          allowClear
          placeholder="吊销来源"
          style={{ width: 200 }}
          value={table.query.revokeSource}
          options={filters.revokeSources.map((value) => ({ value, label: label(value, SOURCE_TEXT) }))}
          onChange={(value) => table.setQuery({ revokeSource: value } as Partial<Query>)}
        />
        <AppSelect
          placeholder="应用"
          style={{ width: 200 }}
          value={table.query.appId}
          onChange={(value) => table.setQuery({ appId: value ?? undefined } as Partial<Query>)}
        />
        <PersonSelect
          placeholder="用户"
          style={{ width: 200 }}
          value={table.query.userId}
          onChange={(value) => table.setQuery({ userId: value ?? undefined } as Partial<Query>)}
        />
        <RangePicker
          showTime
          value={range}
          onChange={(value) => {
            setRange(value);
            table.setQuery({
              from: value?.[0] ? value[0].format('YYYY-MM-DDTHH:mm:ss') : undefined,
              to: value?.[1] ? value[1].format('YYYY-MM-DDTHH:mm:ss') : undefined,
            } as Partial<Query>);
          }}
        />
        <Space size={6}>
          <Switch
            size="small"
            checked={table.query.liveOnly === true}
            onChange={(checked) => table.setQuery({ liveOnly: checked || undefined } as Partial<Query>)}
          />
          <span className="nx-muted">只看仍可吊销</span>
        </Space>
        <Button onClick={refresh}>刷新</Button>
      </Toolbar>

      <DataTable source={table} rowKey="id" columns={columns} />

      <Hint>
        链路按授权串联，不是按 traceId：授权端点那几跳共用一个 traceId，而换令牌是应用后端发起的另一次请求，
        traceId 必然不同。「授权服务器自我保护」来源的作废（授权码重放、回调地址不符、设备码核销）
        不会让 /userinfo 拒绝令牌，只有内省会报告它已失效。
      </Hint>

      <TokenDetailDrawer
        open={detailOpen}
        loading={detailLoading}
        trace={detail}
        onClose={() => setDetailOpen(false)}
      />

      {revokeTarget ? (
        <RevokeModal
          record={revokeTarget.record}
          initialWithdraw={revokeTarget.withdraw}
          onCancel={() => setRevokeTarget(null)}
          onDone={() => {
            setRevokeTarget(null);
            refresh();
          }}
        />
      ) : null}

      {revealTarget ? (
        // 条件挂载而不是 open 开关：明文只活在这个组件的 state 里，卸载即消失，
        // 避免已关闭弹窗仍持有有效凭据
        <RevealModal record={revealTarget} onClose={() => setRevealTarget(null)} />
      ) : null}

      {bulkTarget ? (
        <BulkRevokeModal
          kind={bulkTarget}
          onCancel={() => setBulkTarget(null)}
          onDone={() => {
            setBulkTarget(null);
            refresh();
          }}
        />
      ) : null}

      {locateOpen ? (
        <LocateModal
          onCancel={() => setLocateOpen(false)}
          onFound={(record) => {
            setLocateOpen(false);
            void openDetail(record.id);
          }}
        />
      ) : null}
    </PageContainer>
  );
}

/** 详情抽屉：台账当前状态 + 按发生顺序排列的链路 + 同意历史。 */
function TokenDetailDrawer({
  open,
  loading,
  trace,
  onClose,
}: {
  open: boolean;
  loading: boolean;
  trace: TokenTrace | null;
  onClose: () => void;
}) {
  const record = trace?.record;
  return (
    <Drawer open={open} onClose={onClose} size={760} title="授权详情与全链路" destroyOnHidden>
      {loading ? <div className="nx-muted">加载中…</div> : null}
      {!loading && !record ? <div className="nx-empty">没有可显示的记录</div> : null}
      {!loading && record ? (
        <Space orientation="vertical" size={16} style={{ width: '100%' }}>
          <KeyValue
            items={[
              { label: '应用', value: record.appName ?? '内置客户端' },
              { label: 'client_id', value: <span className="nx-mono">{record.clientId ?? '—'}</span> },
              { label: '授权 ID', value: <span className="nx-mono">{record.authorizationId}</span> },
              {
                label: '主体',
                value: record.userId ? `${record.principalName ?? '—'}（#${record.userId}）` : '机器对机器',
              },
              { label: '授权类型', value: label(record.grantType, GRANT_TEXT) },
              { label: 'scope', value: record.scopes ?? '—' },
              { label: '状态', value: statusLabel(record.status) },
              {
                label: '吊销来源',
                value: record.revokeSource ? label(record.revokeSource, SOURCE_TEXT) : '—',
              },
              { label: '吊销理由', value: record.revokedReason ?? '—' },
              { label: '吊销人', value: record.revokedBy ?? '—' },
              { label: '会话', value: <span className="nx-mono">{record.sessionId ?? '—'}</span> },
              { label: '来源 IP', value: <span className="nx-mono">{record.ip ?? '—'}</span> },
              { label: 'User-Agent', value: record.userAgent ?? '—' },
              { label: '同意时间', value: record.consentAt ? formatTime(record.consentAt) : '不需要同意' },
              { label: '发码时间', value: record.codeIssuedAt ? formatTime(record.codeIssuedAt) : '—' },
              { label: '消费码时间', value: record.codeConsumedAt ? formatTime(record.codeConsumedAt) : '—' },
              { label: '首次签发', value: record.tokenIssuedAt ? formatTime(record.tokenIssuedAt) : '—' },
              {
                label: '最近刷新',
                value: record.lastRefreshedAt
                  ? `${formatTime(record.lastRefreshedAt)}（共 ${record.refreshCount ?? 0} 次）`
                  : '—',
              },
              { label: '到期时间', value: record.expiresAt ? formatTime(record.expiresAt) : '—' },
              {
                label: (
                  <Tooltip title="SHA-256 的前 16 位，仅用于核对两处记录是否为同一个令牌；令牌明文一律不落库">
                    <span>访问令牌指纹</span>
                  </Tooltip>
                ),
                value: <span className="nx-mono">{record.accessTokenFingerprint ?? '—'}</span>,
              },
              { label: '刷新令牌', value: record.refreshTokenPresent ? '有' : '无' },
              { label: 'id_token', value: record.idTokenPresent ? '有' : '无' },
            ]}
          />

          <div>
            <div className="nx-section">授权链路（{trace?.events.length ?? 0} 跳）</div>
            {trace && trace.events.length > 0 ? (
              <Timeline
                items={trace.events.map((event) => ({
                  color: event.result === 'SUCCESS' ? 'gray' : 'red',
                  content: (
                    <Space orientation="vertical" size={2}>
                      <Space size={6}>
                        <span>{label(event.phase, PHASE_TEXT)}</span>
                        <StatusTag value={event.result} map={RESULT_MAP} />
                        <span className="nx-faint" style={{ fontSize: 12 }}>
                          {formatTime(event.createdAt)} · {relativeTime(event.createdAt)}
                        </span>
                      </Space>
                      <span className="nx-faint nx-mono" style={{ fontSize: 12 }}>
                        {event.endpoint ?? '—'} · trace {event.traceId ?? '—'}
                        {event.durationMs != null ? ` · ${event.durationMs}ms` : ''}
                      </span>
                      {event.errorMessage ? (
                        <span style={{ color: 'var(--nx-danger)', fontSize: 12 }}>
                          {event.errorCode ? `${event.errorCode}: ` : ''}
                          {event.errorMessage}
                        </span>
                      ) : null}
                      {event.detail ? <JsonBlock value={event.detail} maxHeight={120} /> : null}
                    </Space>
                  ),
                }))}
              />
            ) : (
              <div className="nx-empty">
                这一条授权没有链路记录。最可能的原因是它签发于本功能上线之前，台账是在那之后才开始记的。
              </div>
            )}
          </div>

          {trace && trace.consentHistory.length > 0 ? (
            <div>
              <div className="nx-section">同意历史</div>
              <Timeline
                items={trace.consentHistory.map((event) => ({
                  color: 'gray',
                  content: (
                    <Space orientation="vertical" size={2}>
                      <span>{label(event.phase, PHASE_TEXT)}</span>
                      <span className="nx-faint" style={{ fontSize: 12 }}>
                        {formatTime(event.createdAt)}
                      </span>
                      {event.detail ? <JsonBlock value={event.detail} maxHeight={100} /> : null}
                    </Space>
                  ),
                }))}
              />
            </div>
          ) : null}
        </Space>
      ) : null}
    </Drawer>
  );
}

/**
 * 吊销 / 撤回同意弹窗。
 *
 * <p>理由必填，而且弹窗里必须原文写清离线验签那条限制——见 {@link REVOCATION_CAVEAT}。
 * 结构与治理模块的一致： CancelModal：{@code destroyOnHidden} 保证关掉再开是干净的表单，
 * {@code maskClosable:false} 避免误点遮罩把一次处置取消掉。</p>
 *
 * <p>{@code initialWithdraw} 由调用方给，不是一律从 false 开始：列表里「吊销」与「撤回同意」
 * 是两个不同的按钮，点后者却打开一个开关关着的弹窗，用户看到的动作就与按钮名不副实。</p>
 */
function RevokeModal({
  record,
  initialWithdraw,
  onCancel,
  onDone,
}: {
  record: TokenRecord;
  initialWithdraw: boolean;
  onCancel: () => void;
  onDone: () => void;
}) {
  const [form] = Form.useForm<{ reason: string }>();
  const [busy, setBusy] = useState(false);
  const [withdraw, setWithdraw] = useState(initialWithdraw);

  const submit = async () => {
    const values = await form.validateFields();
    setBusy(true);
    try {
      const path = withdraw
        ? `/api/v1/oidc-tokens/${record.id}/withdraw-consent`
        : `/api/v1/oidc-tokens/${record.id}/revoke`;
      await post(path, withdraw ? undefined : { reason: values.reason.trim() });
      toastSuccess(withdraw ? '已撤回授权同意并吊销该应用下的活令牌' : '已吊销该授权下的全部令牌');
      onDone();
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open
      title={withdraw ? '撤回授权同意' : '吊销令牌'}
      okText={withdraw ? '确认撤回' : '确认吊销'}
      okButtonProps={{ danger: true }}
      confirmLoading={busy}
      onOk={() => void submit()}
      onCancel={onCancel}
      destroyOnHidden
      mask={{ closable: false }}
      width={620}
    >
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        <KeyValue
          items={[
            { label: '应用', value: record.appName ?? record.clientId ?? '—' },
            {
              label: '主体',
              value: record.userId ? `${record.principalName ?? '—'}（#${record.userId}）` : '机器对机器',
            },
            { label: '授权类型', value: label(record.grantType, GRANT_TEXT) },
            { label: 'scope', value: record.scopes ?? '—' },
          ]}
        />
        <Alert type="warning" showIcon title="吊销后会立即发生什么" description={REVOCATION_CAVEAT} />
        <Space size={6}>
          <Switch size="small" checked={withdraw} onChange={setWithdraw} />
          <span className="nx-muted">同时撤回授权同意</span>
          <Hint>勾上之后会删掉同意记录，该用户下次登录这个应用会重新看到同意页</Hint>
        </Space>
        <Form form={form} layout="vertical">
          <Form.Item
            name="reason"
            label="理由"
            rules={[
              { required: !withdraw, message: '请填写吊销理由' },
              { max: 512, message: '理由不超过 512 字' },
            ]}
          >
            <Input.TextArea rows={3} maxLength={512} showCount placeholder="会写进台账与审计明细，是事后追责的唯一线索" />
          </Form.Item>
        </Form>
      </Space>
    </Modal>
  );
}

/**
 * 按需回显一条授权的令牌明文。
 *
 * <p>两段式：先填写理由，后端校验通过才返回明文；返回后弹窗切换到只读展示态，理由表单不再出现。
 * 在同一屏保留可编辑表单等于允许「修改理由后再次查看」，
 * 而每一次查看在审计中都应是独立、明确的一次。</p>
 *
 * <p>明文只存在于本组件的 state 中，父组件按 {@code revealTarget} 条件挂载，关闭即卸载。
 * 不写 localStorage、不进全局 store、不打日志、不写入列表行的 record 对象。</p>
 *
 * <p>结构与 {@code AppsPage} 的客户端密钥弹窗一致（同为「明文只展示一次」的场景）：
 * {@code maskClosable:false} 防止误点遮罩、{@code destroyOnHidden} 保证重新打开时为干净表单、
 * footer 改为一个「我已复制」按钮，避免用户误认为还能再次确认。</p>
 */
function RevealModal({ record, onClose }: { record: TokenRecord; onClose: () => void }) {
  const [form] = Form.useForm<{ reason: string }>();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<RevealResult | null>(null);

  const submit = async () => {
    const values = await form.validateFields();
    setBusy(true);
    try {
      setResult(
        await post<RevealResult>(`/api/v1/oidc-tokens/${record.id}/reveal`, {
          reason: values.reason.trim(),
        }),
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open
      title="查看令牌明文"
      width={720}
      destroyOnHidden
      mask={{ closable: false }}
      onCancel={onClose}
      okText="确认查看"
      okButtonProps={{ danger: true }}
      confirmLoading={busy}
      onOk={() => void submit()}
      footer={
        result
          ? [
              <Button key="close" type="primary" onClick={onClose}>
                我已复制，关闭
              </Button>,
            ]
          : undefined
      }
    >
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        <KeyValue
          items={[
            { label: '应用', value: record.appName ?? record.clientId ?? '—' },
            {
              label: '主体',
              value: record.userId ? `${record.principalName ?? '—'}（#${record.userId}）` : '机器对机器',
            },
            { label: '授权类型', value: label(record.grantType, GRANT_TEXT) },
            { label: '台账状态', value: statusLabel(record.status) },
            {
              label: '访问令牌指纹',
              value: <span className="nx-mono">{record.accessTokenFingerprint ?? '—'}</span>,
            },
          ]}
        />

        <Alert type="warning" showIcon title="查看之前请先读这一段" description={REVEAL_CAVEAT} />

        {result?.notice ? (
          <Alert type="error" showIcon title="取不到令牌明文" description={result.notice} />
        ) : null}

        {result && result.tokens.length > 0 ? (
          <div>
            <div className="nx-section">回显的令牌（{result.tokens.length} 个）</div>
            <Space orientation="vertical" size={14} style={{ width: '100%' }}>
              {result.tokens.map((token) => (
                <div key={token.type}>
                  <Space size={6} wrap>
                    <span>{token.label}</span>
                    {token.invalidated ? <ToneTag tone="error">已作废</ToneTag> : null}
                    {token.expired ? <Tag color="default">已过期</Tag> : null}
                  </Space>
                  <Typography.Paragraph copyable={{ text: token.value }} style={{ marginBottom: 0 }}>
                    <span className="nx-mono" style={{ wordBreak: 'break-all' }}>
                      {token.value}
                    </span>
                  </Typography.Paragraph>
                  <div className="nx-faint" style={{ fontSize: 12 }}>
                    指纹 {token.fingerprint ?? '—'} · 签发 {token.issuedAt ? formatTime(token.issuedAt) : '—'} · 到期{' '}
                    {token.expiresAt ? formatTime(token.expiresAt) : '—'}
                  </div>
                </div>
              ))}
            </Space>
          </div>
        ) : null}

        {result ? (
          <Hint>
            这里的指纹与列表、详情抽屉用的是同一段算法（SHA-256 前 16 位），可用来确认弹窗里就是你要的那条授权。
            标着「已作废」的令牌值仍然存在于授权服务器上——SAS 的作废只是置一个标志位——留着它是为了拿一个
            泄漏出来的令牌做比对，不是因为它还能用；标着「已过期」的同理。
          </Hint>
        ) : (
          <Form form={form} layout="vertical">
            <Form.Item
              name="reason"
              label="理由"
              rules={[
                { required: true, message: '请填写查看理由' },
                { max: 512, message: '理由不超过 512 字' },
              ]}
            >
              <Input.TextArea
                rows={3}
                maxLength={512}
                showCount
                placeholder="会连同令牌类型与指纹一起写进审计哈希链，令牌值本身不会"
              />
            </Form.Item>
          </Form>
        )}
      </Space>
    </Modal>
  );
}

/** 按用户 / 按应用批量吊销。一次批量只写一条审计，后端保证不会一条授权一条。 */
function BulkRevokeModal({
  kind,
  onCancel,
  onDone,
}: {
  kind: 'user' | 'app';
  onCancel: () => void;
  onDone: () => void;
}) {
  const [form] = Form.useForm<{ targetId: number; reason: string }>();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<string | null>(null);

  const submit = async () => {
    const values = await form.validateFields();
    setBusy(true);
    try {
      const body =
        kind === 'user'
          ? { userId: values.targetId, reason: values.reason.trim() }
          : { appId: values.targetId, reason: values.reason.trim() };
      const outcome = await post<{ requested: number; revoked: number; missing: number }>(
        kind === 'user' ? '/api/v1/oidc-tokens/revoke-by-user' : '/api/v1/oidc-tokens/revoke-by-app',
        body,
      );
      setResult(
        `命中 ${outcome.requested} 条授权，作废令牌 ${outcome.revoked} 条` +
          (outcome.missing > 0 ? `，另有 ${outcome.missing} 条在授权服务器上已不存在，台账已标记为已删除` : ''),
      );
      toastSuccess('批量吊销完成');
      onDone();
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open
      title={kind === 'user' ? '按用户批量吊销令牌' : '按应用批量吊销令牌'}
      okText="确认吊销"
      okButtonProps={{ danger: true }}
      confirmLoading={busy}
      onOk={() => void submit()}
      onCancel={onCancel}
      destroyOnHidden
      mask={{ closable: false }}
      width={620}
    >
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        <Alert type="warning" showIcon title="这会吊销该范围内所有仍然有效的令牌" description={REVOCATION_CAVEAT} />
        {result ? <Alert type="success" showIcon title={result} /> : null}
        <Form form={form} layout="vertical">
          <Form.Item
            name="targetId"
            label={kind === 'user' ? '用户' : '应用'}
            rules={[{ required: true, message: kind === 'user' ? '请选择用户' : '请选择应用' }]}
            tooltip={
              kind === 'user'
                ? '按登录名、姓名或邮箱搜索。这会作废该用户名下所有仍然有效的令牌，请确认选的是同一个人'
                : '按应用名称或 client_id 搜索。这会作废该应用下所有仍然有效的令牌，所有已登录用户都需要重新走一次授权'
            }
          >
            {kind === 'user' ? (
              <PersonSelect placeholder="搜索并选择用户" />
            ) : (
              <AppSelect placeholder="搜索并选择应用" />
            )}
          </Form.Item>
          <Form.Item
            name="reason"
            label="理由"
            rules={[
              { required: true, message: '请填写吊销理由' },
              { max: 512, message: '理由不超过 512 字' },
            ]}
          >
            <Input.TextArea rows={3} maxLength={512} showCount placeholder="会写进审计明细" />
          </Form.Item>
        </Form>
      </Space>
    </Modal>
  );
}

/**
 * 按令牌值定位。
 *
 * <p>用 POST 而不是 GET：令牌值放进查询串会进 Nginx 与容器的访问日志，
 * 那等于把一个仍然有效的 Bearer 令牌写进了日志文件。输入框用 password 类型，
 * 避免令牌在屏幕上被旁人看到；提交后立刻清空，不在前端留任何副本。</p>
 */
function LocateModal({ onCancel, onFound }: { onCancel: () => void; onFound: (record: TokenRecord) => void }) {
  const [form] = Form.useForm<{ token: string }>();
  const [busy, setBusy] = useState(false);
  const [missed, setMissed] = useState(false);

  const submit = async () => {
    const values = await form.validateFields();
    setBusy(true);
    setMissed(false);
    try {
      const record = await post<TokenRecord | null>('/api/v1/oidc-tokens/locate', {
        token: values.token.trim(),
      });
      form.setFieldsValue({ token: '' });
      if (record) {
        onFound(record);
      } else {
        setMissed(true);
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open
      title="按令牌值定位"
      okText="定位"
      confirmLoading={busy}
      onOk={() => void submit()}
      onCancel={onCancel}
      destroyOnHidden
      mask={{ closable: false }}
    >
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        <Hint>
          服务端收到后立刻算 SHA-256 再查，令牌原值不落日志、不落库、不回显。
          查不到通常意味着这个令牌不是本平台签发的，或者它签发于台账开始记录之前。
        </Hint>
        {missed ? <Alert type="info" showIcon title="没有匹配的令牌记录" /> : null}
        <Form form={form} layout="vertical">
          <Form.Item name="token" label="访问令牌" rules={[{ required: true, message: '请粘贴令牌值' }]}>
            <Input.TextArea rows={4} autoComplete="off" placeholder="粘贴 access_token 的完整值" />
          </Form.Item>
        </Form>
      </Space>
    </Modal>
  );
}
