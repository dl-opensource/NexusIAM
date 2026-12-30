import { useLayoutEffect, useState } from 'react';
import {
  Alert,
  Button,
  Col,
  DatePicker,
  Drawer,
  Form,
  Input,
  InputNumber,
  Modal,
  Row,
  Select,
  Space,
  Switch,
  Tabs,
  Tooltip,
  type TableColumnsType,
} from 'antd';
import dayjs, { type Dayjs } from 'dayjs';
import { get, post, reasonOf, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { DelegationSelect } from '@/components/EntitySelects';
import { PageContainer } from '@/components/PageContainer';
import { SubjectIdField, useWatchedString } from '@/components/SubjectIdField';
import { ConfirmAction, Hint, JsonBlock, KeyValue, StatusTag, TagList, Toolbar } from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastError, toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

const API = '/api/v1/delegations';

/**
 * 自助检索端点：后端把授权方强制钉在当前登录用户身上（{@code NhiDelegationService#mine}
 * 用 {@code forcedDelegatorType/Id} 覆盖请求参数），因此请求里带 delegatorId 不起作用。
 */
const MINE_API = `${API}/mine`;

const ISO_LOCAL = 'YYYY-MM-DDTHH:mm:ss';

interface DelegationRow {
  id: number;
  delegationId?: string;
  delegatorType?: string;
  delegatorId?: number;
  delegatorName?: string;
  delegateType?: string;
  delegateId?: number;
  delegateName?: string;
  scopeType?: string;
  scopeValues?: string[];
  effectiveScope?: string[];
  chainDepth?: number;
  parentDelegationId?: string;
  chain?: string[];
  requireConfirmation?: boolean;
  maxUses?: number;
  usedCount?: number;
  remainingUses?: number | null;
  effectiveAt?: string;
  expireAt?: string;
  remainingSeconds?: number;
  revokedAt?: string;
  revokedBy?: string;
  revokeReason?: string;
  status?: string;
  usable?: boolean;
  unusableReason?: string;
  createdAt?: string;
  updatedAt?: string;
}

interface QueryState {
  keyword?: string;
  delegatorType?: string;
  delegateType?: string;
  scopeType?: string;
  status?: string;
  parentDelegationId?: string;
  chainedOnly?: boolean;
  includeExpired?: boolean;
  expiringWithinDays?: number;
  from?: string;
  to?: string;
}

/**
 * 自助视角的检索条件。
 *
 * <p>刻意没有 {@code delegatorId} / {@code delegatorType}：后端将授权方固定为当前登录用户，
 * 传入也不生效，做成筛选控件即是一个永远不起作用的按钮。受托方类型 / 父委派 / 委派链深度
 * 是审查视角关心的维度，自助视角只保留「本人授予的委派当前状态」所需的五个条件。</p>
 */
interface MineQuery {
  keyword?: string;
  scopeType?: string;
  status?: string;
  includeExpired?: boolean;
  expiringWithinDays?: number;
}

/** 撤销 / 暂停 / 恢复共用后端同一个接口，靠 status 区分。 */
type TargetStatus = 'REVOKED' | 'SUSPENDED' | 'ACTIVE';

type FormValues = Record<string, unknown>;

const SUBJECT_TYPE_OPTIONS = [
  { label: 'USER（用户）', value: 'USER' },
  { label: 'SERVICE_ACCOUNT（服务账号）', value: 'SERVICE_ACCOUNT' },
  { label: 'AGENT（Agent 身份）', value: 'AGENT' },
];

const SUBJECT_TYPE_TEXT: Record<string, string> = {
  USER: '用户',
  SERVICE_ACCOUNT: '服务账号',
  AGENT: 'Agent',
};

const SCOPE_TYPE_OPTIONS = [
  { label: 'ROLE（角色）', value: 'ROLE' },
  { label: 'PERMISSION（权限点）', value: 'PERMISSION' },
  { label: 'RESOURCE（资源）', value: 'RESOURCE' },
  { label: 'TOOL（工具）', value: 'TOOL' },
];

const SCOPE_TYPE_TEXT: Record<string, string> = {
  ROLE: '角色',
  PERMISSION: '权限点',
  RESOURCE: '资源',
  TOOL: '工具',
};

const STATUS_OPTIONS = [
  { label: '生效中', value: 'ACTIVE' },
  { label: '已暂停', value: 'SUSPENDED' },
  { label: '已过期', value: 'EXPIRED' },
  { label: '已撤销', value: 'REVOKED' },
];

/**
 * 自助视角的临期筛选用预设档位而不是自由数字输入：本视角的筛选条件一改就重拉，
 * 数字框每敲一位都会发一次请求。管理视角仍保留自由输入。
 */
const EXPIRING_OPTIONS = [
  { label: '3 天内到期', value: 3 },
  { label: '7 天内到期', value: 7 },
  { label: '14 天内到期', value: 14 },
  { label: '30 天内到期', value: 30 },
];

const ACTION_TEXT: Record<TargetStatus, string> = {
  REVOKED: '撤销',
  SUSPENDED: '暂停',
  ACTIVE: '恢复',
};

function emptyToNull(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  return value.trim() === '' ? null : value;
}

function toLines(value: unknown): string[] {
  return String(value ?? '')
    .split('\n')
    .map((item) => item.trim())
    .filter((item) => item !== '');
}

function toIso(value: unknown): string | null {
  return dayjs.isDayjs(value) && value.isValid() ? value.format(ISO_LOCAL) : null;
}

function subjectOf(type?: string, id?: number, name?: string): string {
  const kind = SUBJECT_TYPE_TEXT[String(type ?? '')] ?? type ?? '-';
  return name ? `${kind} · ${name}` : `${kind} · #${id ?? '-'}`;
}

/** 管理视角与自助视角共用同一套单元格渲染，两个表格不会因为分头写而渐渐说不一样的话。 */
function effectiveScopeCell(record: DelegationRow) {
  const effective = record.effectiveScope ?? [];
  const requested = record.scopeValues ?? [];
  // 申请与实际生效不一致说明被收窄过（通常是再委派时被父委派压过），必须让审查者看见
  return (
    <Space orientation="vertical" size={2}>
      <TagList values={effective} max={3} />
      {effective.length === requested.length ? null : (
        <Hint>申请 {requested.length} 项，实际生效 {effective.length} 项</Hint>
      )}
    </Space>
  );
}

function usableCell(record: DelegationRow) {
  return record.usable === true ? <StatusTag value="ALLOW" /> : <Hint>{record.unusableReason ?? '不可行使'}</Hint>;
}

/**
 * 把后端给的剩余秒数转成可读文本。
 *
 * <p>负数表示已经过期，这里返回 null 而不是自己断言「已过期」：过期原因由「可行使」列
 * 取后端的 {@code unusableReason}，两处各写一份会不一致。</p>
 */
function remainingText(seconds?: number | null): string | null {
  if (seconds == null || seconds <= 0) {
    return null;
  }
  const minutes = Math.floor(seconds / 60);
  if (minutes < 1) {
    return '剩不到 1 分钟';
  }
  if (minutes < 60) {
    return `剩 ${minutes} 分钟`;
  }
  const hours = Math.floor(minutes / 60);
  if (hours < 24) {
    return `剩 ${hours} 小时`;
  }
  return `剩 ${Math.floor(hours / 24)} 天`;
}

/**
 * 权限委派：人或上游 Agent 把自身权限的一个子集，在限定时间与次数内交给 Agent 行使。
 *
 * <p>两个视角用页签分开，沿用临时权限 / 审批处置 / 访问审查三页的同一套结构：自助视角不挂任何
 * 权限点，管理视角由 {@code delegation:read} 控制显隐。</p>
 *
 * <ul>
 *   <li>「我授予的」走 {@code GET /api/v1/delegations/mine}，{@code ApiAccessRules} 里登记的是
 *       {@code any(GET, ...)} —— 只要登录就能查，授权方由服务端钉在当前用户身上。<b>刻意不做权限门禁</b>：
 *       按 {@code delegation:read} 挡住它就正好挡住了它服务的那批人（借出权限的普通员工）。
 *       撤销 / 暂停 / 恢复同样放行给本人：{@code NhiDelegationService#requireRevokeAuthority}
 *       只在处置他人委派时才升级到 {@code delegation:revoke}，而 {@code /mine} 返回的每一行
 *       授权方都是本人。</li>
 *   <li>「全部委派（管理）」走 {@code GET /api/v1/delegations}，控制器要求 {@code delegation:read}，
 *       因此没有该权限点时整个页签不出现 —— 渲染出来只会是一张 403 的空表。</li>
 * </ul>
 *
 * <p>后端是"授予 + 撤销"模型，没有 PUT / DELETE，因此这一页不提供编辑与删除，只读检索 + 授予 + 状态处置。
 * 列表也不用 CrudPage：它的删除按钮无法关掉，而这里根本没有 DELETE 接口。</p>
 */
export default function DelegationsPage() {
  const { hasPermission } = useSession();
  const canReadAll = hasPermission('delegation:read');
  // 管理员落在管理视角（与本页此前的唯一形态一致）；没有 delegation:read 的人直接落在自助视角，
  // 首屏不会去撞一次注定 403 的全量检索。Tabs 的页签是懒渲染的，没点开就不发请求。
  const [tab, setTab] = useState<'all' | 'mine'>(canReadAll ? 'all' : 'mine');

  const items = [
    ...(canReadAll ? [{ key: 'all', label: '全部委派（管理）', children: <AdminPanel /> }] : []),
    { key: 'mine', label: '我授予的', children: <MinePanel /> },
  ];

  return (
    <PageContainer
      title="权限委派"
      description="把某个主体的权限子集，在限定时间、次数与范围内交给 Agent 行使；授予后不可编辑，只能撤销或暂停"
    >
      <Tabs activeKey={tab} onChange={(key) => setTab(key as 'all' | 'mine')} items={items} />
    </PageContainer>
  );
}

/** 管理视角：全量检索 + 授予 + 单条状态处置 + 按授权方批量撤销，权限门禁与本页此前完全一致。 */
function AdminPanel() {
  const { hasPermission } = useSession();
  const [draft, setDraft] = useState<QueryState>({});
  const [range, setRange] = useState<[Dayjs | null, Dayjs | null] | null>(null);
  const [detail, setDetail] = useState<DelegationRow | null>(null);
  const [granting, setGranting] = useState(false);
  const [pending, setPending] = useState<{ record: DelegationRow; status: TargetStatus } | null>(null);
  const [revokingAll, setRevokingAll] = useState(false);

  const table = usePagedTable<DelegationRow, QueryState>(
    (query) => get<PageResult<DelegationRow>>(API, query),
    // 管理视角默认连已过期与已撤销一起看，否则复盘时找不到历史授权
    { pageSize: 20, query: { includeExpired: true } },
  );

  const applyQuery = () => {
    table.setQuery({
      ...draft,
      from: range?.[0] ? range[0].format(ISO_LOCAL) : undefined,
      to: range?.[1] ? range[1].format(ISO_LOCAL) : undefined,
    });
  };

  const resetQuery = () => {
    setDraft({});
    setRange(null);
    table.resetQuery({ includeExpired: true });
  };

  const canGrant = hasPermission('delegation:grant');
  const canRevoke = hasPermission('delegation:revoke');

  const columns: TableColumnsType<DelegationRow> = [
    { title: '委派标识', dataIndex: 'delegationId', width: 220, render: (value) => <span className="nx-mono">{String(value ?? '-')}</span> },
    {
      title: '委派方',
      dataIndex: 'delegatorName',
      width: 200,
      render: (_: unknown, record) => subjectOf(record.delegatorType, record.delegatorId, record.delegatorName),
    },
    {
      title: '受托方',
      dataIndex: 'delegateName',
      width: 200,
      render: (_: unknown, record) => subjectOf(record.delegateType, record.delegateId, record.delegateName),
    },
    {
      title: '范围类型',
      dataIndex: 'scopeType',
      width: 100,
      render: (value) => SCOPE_TYPE_TEXT[String(value ?? '')] ?? String(value ?? '-'),
    },
    {
      title: '生效范围',
      dataIndex: 'effectiveScope',
      width: 240,
      render: (_: unknown, record) => effectiveScopeCell(record),
    },
    { title: '链深度', dataIndex: 'chainDepth', width: 80 },
    { title: '父委派', dataIndex: 'parentDelegationId', width: 200, render: (value) => (value ? <span className="nx-mono">{String(value)}</span> : <span className="nx-faint">直接授予</span>) },
    {
      title: '次数',
      dataIndex: 'usedCount',
      width: 110,
      render: (value, record) =>
        record.maxUses && record.maxUses > 0 ? `${value ?? 0} / ${record.maxUses}` : `${value ?? 0} / 不限`,
    },
    { title: '需人工确认', dataIndex: 'requireConfirmation', width: 100, render: (value) => (value === true ? '是' : '否') },
    { title: '生效时间', dataIndex: 'effectiveAt', width: 170, render: (value) => (value ? formatTime(String(value)) : '-') },
    { title: '过期时间', dataIndex: 'expireAt', width: 170, render: (value) => (value ? formatTime(String(value)) : '-') },
    { title: '状态', dataIndex: 'status', width: 90, render: (value) => <StatusTag value={value == null ? null : String(value)} /> },
    {
      title: '可行使',
      dataIndex: 'usable',
      width: 150,
      render: (_: unknown, record) => usableCell(record),
    },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 200,
      render: (_: unknown, record: DelegationRow) => (
        <Space size={2} wrap>
          <Button type="link" size="small" onClick={() => setDetail(record)}>
            详情
          </Button>
          {canRevoke && record.status !== 'REVOKED' ? (
            <Button type="link" size="small" danger onClick={() => setPending({ record, status: 'REVOKED' })}>
              撤销
            </Button>
          ) : null}
          {canRevoke && record.status === 'ACTIVE' ? (
            <Button type="link" size="small" onClick={() => setPending({ record, status: 'SUSPENDED' })}>
              暂停
            </Button>
          ) : null}
          {canRevoke && record.status === 'SUSPENDED' ? (
            <Button type="link" size="small" onClick={() => setPending({ record, status: 'ACTIVE' })}>
              恢复
            </Button>
          ) : null}
        </Space>
      ),
    },
  ];

  return (
    <>
      <Toolbar>
        <Input.Search
          allowClear
          placeholder="按委派标识搜索"
          style={{ width: 220 }}
          value={draft.keyword ?? ''}
          onChange={(event) => setDraft({ ...draft, keyword: event.target.value })}
          onSearch={applyQuery}
        />
        <Select
          allowClear
          placeholder="委派方类型"
          style={{ width: 170 }}
          options={SUBJECT_TYPE_OPTIONS}
          value={draft.delegatorType}
          onChange={(value) => setDraft({ ...draft, delegatorType: value })}
        />
        <Select
          allowClear
          placeholder="受托方类型"
          style={{ width: 170 }}
          options={SUBJECT_TYPE_OPTIONS}
          value={draft.delegateType}
          onChange={(value) => setDraft({ ...draft, delegateType: value })}
        />
        <Select
          allowClear
          placeholder="范围类型"
          style={{ width: 150 }}
          options={SCOPE_TYPE_OPTIONS}
          value={draft.scopeType}
          onChange={(value) => setDraft({ ...draft, scopeType: value })}
        />
        <Select
          allowClear
          placeholder="状态"
          style={{ width: 120 }}
          options={STATUS_OPTIONS}
          value={draft.status}
          onChange={(value) => setDraft({ ...draft, status: value })}
        />
        <Input
          allowClear
          placeholder="父委派标识"
          style={{ width: 200 }}
          value={draft.parentDelegationId ?? ''}
          onChange={(event) => setDraft({ ...draft, parentDelegationId: event.target.value })}
        />
        <InputNumber
          min={1}
          controls={false}
          placeholder="N 天内到期"
          style={{ width: 120 }}
          value={draft.expiringWithinDays}
          onChange={(value) => setDraft({ ...draft, expiringWithinDays: value ?? undefined })}
        />
        <Space size={6}>
          <Tooltip title="只看 chain_depth > 1 的再委派，用于检查权限被转授了几层">
            <Switch
              size="small"
              checked={draft.chainedOnly === true}
              onChange={(checked) => setDraft({ ...draft, chainedOnly: checked })}
            />
          </Tooltip>
          <Hint>只看再委派</Hint>
        </Space>
        <DatePicker.RangePicker
          showTime
          format="YYYY-MM-DD HH:mm:ss"
          value={range}
          onChange={(value) => setRange(value)}
        />
        <Button onClick={applyQuery}>查询</Button>
        <Button onClick={resetQuery}>重置</Button>
        <div style={{ flex: 1 }} />
        {canRevoke ? <Button danger onClick={() => setRevokingAll(true)}>批量撤销</Button> : null}
        {canGrant ? (
          <Button type="primary" onClick={() => setGranting(true)}>
            授予委派
          </Button>
        ) : null}
      </Toolbar>

      <DataTable<DelegationRow> source={table} rowKey="id" columns={columns} />

      <DetailDrawer record={detail} onClose={() => setDetail(null)} />

      <GrantModal
        open={granting}
        onCancel={() => setGranting(false)}
        onGranted={() => {
          setGranting(false);
          void table.reload();
        }}
      />
      <StatusModal
        pending={pending}
        onCancel={() => setPending(null)}
        onDone={() => {
          setPending(null);
          void table.reload();
        }}
      />
      <RevokeAllModal open={revokingAll} onCancel={() => setRevokingAll(false)} onDone={() => void table.reload()} />
    </>
  );
}

/**
 * 「我授予的」自助视角：普通员工查看本人授予过哪些权限，并可随时收回。
 *
 * <p>与 {@link AdminPanel} 的差别不只是少几个筛选条件：</p>
 * <ul>
 *   <li>数据源是 {@code GET /api/v1/delegations/mine}，授权方由服务端固定为当前登录账号，
 *       因此这里既没有「委派方」列也没有委派方筛选：该值恒为本人，做成控件即是一个永远不起作用的按钮；</li>
 *   <li>撤销 / 暂停 / 恢复<b>不判</b> {@code delegation:revoke}：{@code /mine} 返回的每一行授权方都是本人，
 *       后端 {@code requireRevokeAuthority} 对本人处置直接放行。按管理权限点门禁会使按钮
 *       对真正需要它的员工始终不可用；</li>
 *   <li>不提供「授予委派」：现有授予表单要求手填授权方类型与主键 ID（管理员代他人授权的形态），
 *       本人自助授予需另行实现一版把授权方固定为当前账号的表单，不在本视角内；</li>
 *   <li>不提供「批量撤销」：{@code POST /api/v1/delegations/revoke-all} 在
 *       {@code ApiAccessRules} 中要求 {@code delegation:revoke}，普通员工点击必然返回 403。</li>
 * </ul>
 */
function MinePanel() {
  const [detail, setDetail] = useState<DelegationRow | null>(null);
  const [pending, setPending] = useState<{ record: DelegationRow; status: TargetStatus } | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const [keyword, setKeyword] = useState('');

  const table = usePagedTable<DelegationRow, MineQuery>(
    async (query) => {
      try {
        const page = await get<PageResult<DelegationRow>>(MINE_API, query);
        setFailed(null);
        return page;
      } catch (error) {
        // usePagedTable 把失败收敛成一张空页，原因必须在这里留住：
        // 空表格会被读成「你确实没有授予过委派」，而真相可能是接口挂了
        setFailed(reasonOf(error));
        throw error;
      }
    },
    // 与管理视角同一口径：默认连已过期与已撤销一起列出，否则「我借出去过什么」查不全
    { pageSize: 20, query: { includeExpired: true } },
  );

  const resetQuery = () => {
    setKeyword('');
    table.resetQuery({ includeExpired: true });
  };

  const columns: TableColumnsType<DelegationRow> = [
    { title: '委派标识', dataIndex: 'delegationId', width: 220, render: (value) => <span className="nx-mono">{String(value ?? '-')}</span> },
    {
      title: '受托方',
      dataIndex: 'delegateName',
      width: 200,
      render: (_: unknown, record) => subjectOf(record.delegateType, record.delegateId, record.delegateName),
    },
    {
      title: '范围类型',
      dataIndex: 'scopeType',
      width: 100,
      render: (value) => SCOPE_TYPE_TEXT[String(value ?? '')] ?? String(value ?? '-'),
    },
    {
      title: '生效范围',
      dataIndex: 'effectiveScope',
      width: 240,
      render: (_: unknown, record) => effectiveScopeCell(record),
    },
    {
      title: '次数',
      dataIndex: 'usedCount',
      width: 110,
      render: (value, record) =>
        record.maxUses && record.maxUses > 0 ? `${value ?? 0} / ${record.maxUses}` : `${value ?? 0} / 不限`,
    },
    { title: '需人工确认', dataIndex: 'requireConfirmation', width: 100, render: (value) => (value === true ? '是' : '否') },
    {
      title: '过期时间',
      dataIndex: 'expireAt',
      width: 230,
      render: (value, record) => {
        const remaining = remainingText(record.remainingSeconds);
        return (
          <Space size={6}>
            <span style={{ whiteSpace: 'nowrap' }}>{value ? formatTime(String(value)) : '-'}</span>
            {remaining ? <Hint>{remaining}</Hint> : null}
          </Space>
        );
      },
    },
    { title: '状态', dataIndex: 'status', width: 90, render: (value) => <StatusTag value={value == null ? null : String(value)} /> },
    {
      title: '可行使',
      dataIndex: 'usable',
      width: 150,
      render: (_: unknown, record) => usableCell(record),
    },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 200,
      render: (_: unknown, record: DelegationRow) => (
        <Space size={2} wrap>
          <Button type="link" size="small" onClick={() => setDetail(record)}>
            详情
          </Button>
          {/* 三个处置动作都不判权限点：本人处置自己发出的委派，后端只要求已登录 */}
          {record.status !== 'REVOKED' ? (
            <Button type="link" size="small" danger onClick={() => setPending({ record, status: 'REVOKED' })}>
              撤销
            </Button>
          ) : null}
          {record.status === 'ACTIVE' ? (
            <Button type="link" size="small" onClick={() => setPending({ record, status: 'SUSPENDED' })}>
              暂停
            </Button>
          ) : null}
          {record.status === 'SUSPENDED' ? (
            <Button type="link" size="small" onClick={() => setPending({ record, status: 'ACTIVE' })}>
              恢复
            </Button>
          ) : null}
        </Space>
      ),
    },
  ];

  const applied = table.query;
  // 空表格要说清是「真的一条都没有」还是「被筛选条件滤掉了」，两种情况的下一步动作完全不同
  const filtered =
    applied.includeExpired === false ||
    applied.status != null ||
    applied.scopeType != null ||
    applied.expiringWithinDays != null ||
    (applied.keyword ?? '').trim() !== '';
  const emptyText = failed
    ? '列表未能加载，原因见上方提示 —— 这不代表你没有授予过委派。'
    : filtered
      ? '没有符合当前筛选条件的委派，清掉筛选条件即可看到你授予过的全部委派。'
      : '你还没有授予过任何委派。授予之后它会出现在这里，你可以随时暂停或撤销。';

  return (
    <>
      <div style={{ marginBottom: 10 }}>
        <Hint>
          只列出你本人发出的委派：授权方由服务端钉在当前登录账号上，因此没有「按授权方筛选」的条件；
          撤销、暂停与恢复自己的委派同样不需要任何管理权限点。
        </Hint>
      </div>

      {failed ? (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 12 }}
          title="委派列表加载失败"
          description={`${failed}。下面的空列表不代表你没有授予过委派。`}
          action={
            <Button size="small" onClick={() => void table.reload()}>
              重试
            </Button>
          }
        />
      ) : null}

      <Toolbar>
        <Input.Search
          allowClear
          placeholder="按委派标识搜索"
          style={{ width: 220 }}
          value={keyword}
          onChange={(event) => setKeyword(event.target.value)}
          onSearch={(value) => table.setQuery({ keyword: value.trim() || undefined })}
        />
        <Select
          allowClear
          placeholder="范围类型"
          style={{ width: 150 }}
          options={SCOPE_TYPE_OPTIONS}
          value={applied.scopeType}
          onChange={(value?: string) => table.setQuery({ scopeType: value })}
        />
        <Select
          allowClear
          placeholder="状态"
          style={{ width: 120 }}
          options={STATUS_OPTIONS}
          value={applied.status}
          onChange={(value?: string) => table.setQuery({ status: value })}
        />
        <Select
          allowClear
          placeholder="临期"
          style={{ width: 140 }}
          options={EXPIRING_OPTIONS}
          value={applied.expiringWithinDays}
          onChange={(value?: number) => table.setQuery({ expiringWithinDays: value })}
        />
        <Space size={6}>
          <Tooltip title="默认连已过期与已撤销的一起列出，便于回看自己借出去过什么；关掉后只看当前生效中的委派。指定了状态筛选时以状态为准。">
            <Switch
              size="small"
              checked={applied.includeExpired !== false}
              onChange={(checked) => table.setQuery({ includeExpired: checked })}
            />
          </Tooltip>
          <Hint>含已过期 / 已撤销</Hint>
        </Space>
        <Button onClick={resetQuery}>重置</Button>
        <div style={{ flex: 1 }} />
        <Button onClick={() => void table.reload()}>刷新</Button>
      </Toolbar>

      <DataTable<DelegationRow>
        source={table}
        rowKey="id"
        columns={columns}
        locale={{ emptyText: <div className="nx-empty">{emptyText}</div> }}
      />

      <DetailDrawer record={detail} onClose={() => setDetail(null)} />
      <StatusModal
        pending={pending}
        onCancel={() => setPending(null)}
        onDone={() => {
          setPending(null);
          void table.reload();
        }}
      />
    </>
  );
}

/** 委派详情抽屉，两个视角共用：同一条记录在哪个视角打开都该看到完全一样的字段。 */
function DetailDrawer({ record, onClose }: { record: DelegationRow | null; onClose: () => void }) {
  return (
    <Drawer title="委派详情" size={760} open={record !== null} onClose={onClose} destroyOnHidden>
      {record ? (
        <>
          <KeyValue
            columns={2}
            items={[
              { label: '委派标识', value: <span className="nx-mono">{record.delegationId}</span> },
              { label: '状态', value: <StatusTag value={record.status} /> },
              { label: '委派方', value: subjectOf(record.delegatorType, record.delegatorId, record.delegatorName) },
              { label: '受托方', value: subjectOf(record.delegateType, record.delegateId, record.delegateName) },
              { label: '范围类型', value: SCOPE_TYPE_TEXT[String(record.scopeType ?? '')] ?? record.scopeType },
              { label: '链深度', value: record.chainDepth },
              { label: '父委派', value: record.parentDelegationId },
              { label: '需人工确认', value: record.requireConfirmation ? '是' : '否' },
              { label: '最大可用次数', value: record.maxUses && record.maxUses > 0 ? record.maxUses : '不限' },
              { label: '已使用次数', value: record.usedCount },
              { label: '剩余次数', value: record.remainingUses == null ? '不限' : record.remainingUses },
              { label: '生效时间', value: record.effectiveAt ? formatTime(record.effectiveAt) : null },
              { label: '过期时间', value: record.expireAt ? formatTime(record.expireAt) : null },
              { label: '剩余秒数', value: record.remainingSeconds },
              { label: '可行使', value: record.usable ? '是' : record.unusableReason ?? '否' },
              { label: '撤销时间', value: record.revokedAt ? formatTime(record.revokedAt) : null },
              { label: '撤销人', value: record.revokedBy },
              { label: '撤销 / 处置原因', value: record.revokeReason },
              { label: '创建时间', value: record.createdAt ? formatTime(record.createdAt) : null },
              { label: '更新时间', value: record.updatedAt ? formatTime(record.updatedAt) : null },
            ]}
          />
          <div style={{ marginTop: 20 }}>
            <Hint>申请范围</Hint>
            <div style={{ marginTop: 6 }}>
              <TagList values={record.scopeValues} />
            </div>
          </div>
          <div style={{ marginTop: 14 }}>
            <Hint>实际生效范围（与授权方权限取交集后）</Hint>
            <div style={{ marginTop: 6 }}>
              <TagList values={record.effectiveScope} />
            </div>
          </div>
          <div style={{ marginTop: 14 }}>
            <Hint>委派链（自根委派到本条）</Hint>
            <div style={{ marginTop: 6 }}>
              <TagList values={record.chain} />
            </div>
          </div>
          <div style={{ marginTop: 20 }}>
            <Hint>原始数据</Hint>
            <div style={{ marginTop: 6 }}>
              <JsonBlock value={record} />
            </div>
          </div>
        </>
      ) : null}
    </Drawer>
  );
}

function GrantModal({
  open,
  onCancel,
  onGranted,
}: {
  open: boolean;
  onCancel: () => void;
  onGranted: () => void;
}) {
  const [form] = Form.useForm<FormValues>();
  const [saving, setSaving] = useState(false);
  const delegatorType = useWatchedString(form, 'delegatorType');
  const delegateType = useWatchedString(form, 'delegateType');

  /**
   * 打开弹窗时把表单 store 重置为本次的 initialValues。
   *
   * <p>FormStore 由 Form.useForm() 持有、存在于本组件中，Modal 的 destroyOnHidden 只销毁
   * {@code <Form>} 组件而不销毁 store。重挂载时 rc-field-form 执行的是
   * {@code store = merge(initialValues, store)}，旧 store 会覆盖新 initialValues，
   * 因此「授予到一半 → 取消 → 再点授予」看到的仍是上一次的委派方与范围，而被后端拒绝过一次的
   * 授权尤其容易按旧值再次提交。resetFields() 执行 {@code store = merge(initialValues)}，
   * 可将其重置，同时清除上次授予失败留下的校验红字。</p>
   *
   * <p>用 useLayoutEffect 而非 useEffect：后者在绘制后才执行，会闪现一帧旧数据。这里只写 resetFields()
   * 即可，前提是**initialValues 是固定常量**（requireConfirmation / maxUses / ttlHours）。
   * 实际时序：rc-dialog 重开弹窗时 animatedVisible 由 useEffect 在渲染之后才置位
   * （DialogWrap 在此之前直接 return null），因此 {@code <Form>} 比本 effect 晚一个 commit 挂载，
   * 挂载时执行的 merge(initialValues, store) 会用旧 store 覆盖新值。常量场景下两边是同一份值，
   * 不显现问题；一旦把 initialValues 改为按记录取值（例如「再次委派」预填上一条），
   * 「编辑 A → 关闭 → 新增」就会显示 A 的委派方与范围。该场景的正确写法是不给 {@code <Form>} 传
   * initialValues，改为在这里 resetFields() 之后 setFieldsValue(本次的值)，见 components/CrudPage.tsx。</p>
   *
   * <p>即便用户在关闭动画未结束时又立刻点开（Form 未卸载、store 不会被 destroyOnHidden 清掉），
   * open 由 false 翻回 true 同样会触发这里。</p>
   */
  useLayoutEffect(() => {
    if (open) {
      form.resetFields();
    }
  }, [open, form]);

  const submit = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    const expireAt = toIso(values.expireAt);
    const hours = typeof values.ttlHours === 'number' ? values.ttlHours : null;
    if (!expireAt && !hours) {
      toastError('必须指定过期时间或有效时长');
      return;
    }
    setSaving(true);
    try {
      await post<DelegationRow>(API, {
        delegatorType: values.delegatorType,
        delegatorId: values.delegatorId ?? null,
        delegateType: values.delegateType,
        delegateId: values.delegateId ?? null,
        scopeType: values.scopeType,
        scopeValues: toLines(values.scopeValues),
        parentDelegationId: emptyToNull(values.parentDelegationId),
        requireConfirmation: values.requireConfirmation === true,
        maxUses: values.maxUses ?? null,
        effectiveAt: toIso(values.effectiveAt),
        expireAt,
        ttlSeconds: expireAt ? null : hours && hours > 0 ? Math.round(hours * 3600) : null,
        reason: emptyToNull(values.reason),
      });
      toastSuccess('委派已授予');
      onGranted();
    } catch {
      // 拦截器已提示，保留表单内容让用户改完重试
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      title="授予委派"
      open={open}
      onCancel={onCancel}
      onOk={() => void submit()}
      confirmLoading={saving}
      okText="授予"
      cancelText="取消"
      width={820}
      destroyOnHidden
      mask={{ closable: false }}
    >
      <div style={{ marginBottom: 12 }}>
        <Hint>
          申请的每一项范围都必须被委派方自身范围覆盖，差一项整条请求被拒（不会静默裁掉超出部分）；受托 Agent
          还必须同租户、账号启用、生命周期 ACTIVE 且已开启委派开关。授予后不可编辑，只能撤销。
        </Hint>
      </div>
      <Form
        form={form}
        layout="vertical"
        initialValues={{ requireConfirmation: true, maxUses: 0, ttlHours: 24 }}
      >
        <Row gutter={16}>
          <Col span={12}>
            <Form.Item name="delegatorType" label="委派方类型" rules={[{ required: true, message: '请选择委派方类型' }]}>
              <Select
                options={SUBJECT_TYPE_OPTIONS}
                // 换类型连带清掉已选主体：用户 ID 当成 Agent ID 提交，委派会挂到另一个主体上，
                // 而列表上只显示一个数字，看不出挂错了
                onChange={() => form.setFieldValue('delegatorId', undefined)}
              />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item
              name="delegatorId"
              label="委派方"
              rules={[{ required: true, message: '请选择或填写委派方' }]}
              tooltip="按名字搜索对应用户 / 服务账号 / Agent；没有对应查询权限时退回填主键 ID"
            >
              <SubjectIdField subjectType={delegatorType} />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="delegateType" label="受托方类型" rules={[{ required: true, message: '请选择受托方类型' }]}>
              <Select
                options={SUBJECT_TYPE_OPTIONS}
                onChange={() => form.setFieldValue('delegateId', undefined)}
              />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item
              name="delegateId"
              label="受托方"
              rules={[{ required: true, message: '请选择或填写受托方' }]}
              tooltip="通常是 Agent 身份；按名字搜索，没有对应查询权限时退回填主键 ID"
            >
              <SubjectIdField subjectType={delegateType} />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="scopeType" label="范围类型" rules={[{ required: true, message: '请选择范围类型' }]}>
              <Select options={SCOPE_TYPE_OPTIONS} />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="maxUses" label="最大可用次数" tooltip="0 表示不限次">
              <InputNumber style={{ width: '100%' }} min={0} max={100000000} />
            </Form.Item>
          </Col>
          <Col span={24}>
            <Form.Item
              name="scopeValues"
              label="范围取值"
              tooltip="每行一条：范围类型为 ROLE 时填角色编码，PERMISSION 时填权限点编码，TOOL 时填工具名（支持 * 通配）"
              rules={[{ required: true, message: '请至少填写一条范围取值' }]}
            >
              <Input.TextArea rows={4} className="nx-mono" placeholder={'crm:read\norder:write'} />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="effectiveAt" label="生效时间" tooltip="留空表示立即生效">
              <DatePicker style={{ width: '100%' }} showTime format="YYYY-MM-DD HH:mm:ss" />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="expireAt" label="过期时间" tooltip="与「有效时长」二选一，最长 90 天；同时填写时以过期时间为准">
              <DatePicker style={{ width: '100%' }} showTime format="YYYY-MM-DD HH:mm:ss" />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="ttlHours" label="有效时长（小时）" tooltip="自生效时间起算，最长 2160 小时（90 天）">
              <InputNumber style={{ width: '100%' }} min={0} max={2160} />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="requireConfirmation" label="行使时要求人工确认" valuePropName="checked">
              <Switch />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item
              name="parentDelegationId"
              label="父委派"
              tooltip="选择即成为该委派的再委派，范围会被父委派进一步收窄。存的是委派标识（字符串），不是数字主键"
            >
              <DelegationSelect placeholder="选择父委派，可留空" />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="reason" label="授予原因" tooltip="写入审计">
              <Input allowClear maxLength={512} />
            </Form.Item>
          </Col>
        </Row>
      </Form>
    </Modal>
  );
}

function StatusModal({
  pending,
  onCancel,
  onDone,
}: {
  pending: { record: DelegationRow; status: TargetStatus } | null;
  onCancel: () => void;
  onDone: () => void;
}) {
  const [reason, setReason] = useState('');
  const [saving, setSaving] = useState(false);
  const target = pending?.status ?? 'REVOKED';

  const submit = async () => {
    if (!pending || reason.trim() === '') {
      return;
    }
    setSaving(true);
    try {
      await post<DelegationRow>(`${API}/${pending.record.id}/revoke`, {
        status: pending.status,
        reason: reason.trim(),
      });
      toastSuccess(`已${ACTION_TEXT[pending.status]}`);
      setReason('');
      onDone();
    } catch {
      // 拦截器已提示
    } finally {
      setSaving(false);
    }
  };

  const describe = (status: TargetStatus) => {
    if (status === 'REVOKED') {
      return '撤销立即生效且不可逆，并会级联撤销由它派生的全部再委派 —— 否则撤销只砍断了委派链的上半截。';
    }
    if (status === 'SUSPENDED') {
      return '暂停后该委派暂时不可行使，可以在过期前恢复；已过期或已撤销的委派无法恢复，只能重新授予。';
    }
    return '恢复后该委派重新可行使；若它已过期，后端会把它收敛成 EXPIRED 并要求重新授予。';
  };

  return (
    <Modal
      title={`${ACTION_TEXT[target]}委派`}
      open={pending !== null}
      onCancel={() => {
        setReason('');
        onCancel();
      }}
      onOk={() => void submit()}
      okText={`确认${ACTION_TEXT[target]}`}
      okButtonProps={{ danger: target === 'REVOKED', disabled: reason.trim() === '' }}
      confirmLoading={saving}
      cancelText="取消"
      destroyOnHidden
      mask={{ closable: false }}
    >
      <div style={{ marginBottom: 10 }}>
        <Hint>
          {pending?.record.delegationId ?? ''} · {subjectOf(pending?.record.delegateType, pending?.record.delegateId, pending?.record.delegateName)}
        </Hint>
      </div>
      <div style={{ marginBottom: 12 }}>
        <Hint>{describe(target)}</Hint>
      </div>
      <Form layout="vertical">
        <Form.Item label="原因（必填，写入审计）" required>
          <Input.TextArea
            rows={3}
            maxLength={255}
            showCount
            value={reason}
            placeholder={target === 'REVOKED' ? '如：受托 Agent 已退役' : '如：等待责任人复核'}
            onChange={(event) => setReason(event.target.value)}
          />
        </Form.Item>
      </Form>
    </Modal>
  );
}

/**
 * 批量撤销：一次性收敛某个委派方名下的全部在途委派（离职、账号停用、Agent 退役）。
 *
 * 影响面远大于单条撤销，因此在弹窗内再套一层 ConfirmAction，并写明撤销条数由后端返回。
 */
function RevokeAllModal({
  open,
  onCancel,
  onDone,
}: {
  open: boolean;
  onCancel: () => void;
  onDone: () => void;
}) {
  const [delegatorType, setDelegatorType] = useState<string>('USER');
  const [delegatorId, setDelegatorId] = useState<number | null>(null);
  const [reason, setReason] = useState('');
  const [saving, setSaving] = useState(false);

  const run = async () => {
    if (!delegatorId || reason.trim() === '') {
      return;
    }
    setSaving(true);
    try {
      // 这三个参数在后端是 @RequestParam，必须走 query string 而不是请求体
      const affected = await post<number>(`${API}/revoke-all`, undefined, {
        params: { delegatorType, delegatorId, reason: reason.trim() },
      });
      toastSuccess(`已撤销 ${affected ?? 0} 条在途委派`);
      setDelegatorId(null);
      setReason('');
      onCancel();
      onDone();
    } catch {
      // 拦截器已提示
    } finally {
      setSaving(false);
    }
  };

  const ready = delegatorId != null && reason.trim() !== '';

  return (
    <Modal
      title="批量撤销在途委派"
      open={open}
      onCancel={onCancel}
      destroyOnHidden
      mask={{ closable: false }}
      footer={[
        <Button key="cancel" onClick={onCancel}>
          取消
        </Button>,
        <ConfirmAction
          key="confirm"
          type="default"
          size="medium"
          disabled={!ready}
          title="确认撤销该主体名下全部在途委派？"
          description="生效中与已暂停的委派会被一次性撤销并级联撤销其派生的再委派，不可恢复。"
          okText="确认撤销全部"
          onConfirm={run}
        >
          {saving ? '提交中' : '确认撤销全部'}
        </ConfirmAction>,
      ]}
    >
      <div style={{ marginBottom: 12 }}>
        <Hint>
          影响范围：指定委派方（USER / SERVICE_ACCOUNT / AGENT）名下所有状态为生效中或已暂停的委派，包含由它们派生的再委派。
          受托方不受影响，但会立刻失去这些授权。
        </Hint>
      </div>
      <Form layout="vertical">
        <Row gutter={16}>
          <Col span={12}>
            <Form.Item label="委派方类型" required>
              <Select
                value={delegatorType}
                options={SUBJECT_TYPE_OPTIONS}
                onChange={(next: string) => {
                  setDelegatorType(next);
                  // 换类型就是换一张实体表，上一个主键在新表里指向的是无关的另一行
                  setDelegatorId(null);
                }}
              />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item
              label="委派方"
              required
              tooltip="按名称搜索选择。该栏决定撤销哪个主体名下的委派，选错一位即会清除另一个主体的授权"
            >
              <SubjectIdField
                subjectType={delegatorType}
                value={delegatorId}
                onChange={(next) => setDelegatorId(next ?? null)}
                placeholder="选择委派方"
              />
            </Form.Item>
          </Col>
          <Col span={24}>
            <Form.Item label="原因（必填，写入审计）" required>
              <Input.TextArea
                rows={3}
                maxLength={255}
                showCount
                value={reason}
                placeholder="如：责任人已离职，收敛其名下全部在途授权"
                onChange={(event) => setReason(event.target.value)}
              />
            </Form.Item>
          </Col>
        </Row>
      </Form>
    </Modal>
  );
}
