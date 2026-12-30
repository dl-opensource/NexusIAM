import { useState } from 'react';
import { Alert, Button, Input, InputNumber, Modal, Select, Space, Switch, Typography } from 'antd';
import { get, post, reasonOf } from '@/api/client';
import { describeIamField, IamFieldUsage, useIamFields, type IamFieldOption } from '@/api/meta';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { DataTable } from '@/components/DataTable';
import { AppSelect } from '@/components/EntitySelects';
import { AttributeMapEditor } from '@/components/FieldMappingEditor';
import { Hint, KeyValue, MetricGrid, StatusTag, TagList, ToneTag } from '@/components/ui';

/** com.nexusiam.sso.proxy.ProxyRouteVO */
interface ProxyRouteRow {
  id: number;
  tenantId?: number;
  name?: string;
  mode?: string;
  matchPathPrefix?: string;
  matchHost?: string | null;
  upstreamUrl?: string | null;
  appId?: number | null;
  appName?: string | null;
  requiredScopes?: string[] | null;
  requiredRoles?: string[] | null;
  cookieDomain?: string | null;
  sessionTtlSeconds?: number | null;
  passUserHeaders?: boolean;
  headerMappings?: Record<string, string> | null;
  stripPath?: boolean;
  status?: string;
  createdAt?: string;
  updatedAt?: string;
}

/** com.nexusiam.sso.proxy.ForwardAuthSimulateResult */
interface SimulateResult {
  allowed?: boolean;
  httpStatus?: number;
  reasonCode?: string | null;
  reasonMessage?: string | null;
  evaluationPath?: string[];
  requestedRouteId?: number | null;
  matchesRequestedRoute?: boolean | null;
  route?: RouteHit | null;
  ambiguousRoutes?: RouteHit[];
  injectedHeaders?: HeaderEntry[];
  matchedRoles?: string[];
  missingRoles?: string[];
  matchedScopes?: string[];
  missingScopes?: string[];
  loginRedirectUrl?: string | null;
  simulatedAs?: string | null;
  tenantResolution?: string | null;
  tenantId?: number | null;
  sessionProbeMode?: boolean;
  warnings?: string[];
  securityNotes?: string[];
}

interface RouteHit {
  id?: number;
  tenantId?: number;
  name?: string;
  mode?: string;
  matchHost?: string | null;
  matchPathPrefix?: string;
  requiredRoles?: string[];
  requiredScopes?: string[];
  passUserHeaders?: boolean;
  upstreamUrl?: string | null;
  stripPath?: boolean;
  status?: string;
}

interface HeaderEntry {
  name?: string;
  value?: string;
  source?: string;
  field?: string;
}

/** GET /forward-auth/stats，com.nexusiam.sso.proxy.ForwardAuthStatsStore.ForwardAuthStatsVO */
interface ForwardAuthStats {
  windowHours?: number;
  redisAvailable?: boolean;
  note?: string | null;
  allowed?: number;
  denied?: number;
  byRoute?: { tenantId?: number; routeId?: number | null; routeName?: string | null; allowed?: number; denied?: number }[];
  byDenyReason?: { tenantId?: number; reason?: string; count?: number }[];
  topSubjects?: { tenantId?: number; routeId?: number | null; userId?: number | null; allowed?: number }[];
  hourly?: { hour?: string; allowed?: number; denied?: number }[];
}

/** GET /forward-auth/deploy-hints */
interface DeployHints {
  mode?: string | null;
  supportedModes?: string[];
  iamBaseUrl?: string;
  verifyEndpoint?: string;
  oauth2AuthEndpoint?: string;
  loginRedirectContract?: string;
  assertionHeaders?: string[];
  securityWarnings?: string[];
  routeCount?: number;
  snippetRouteLimit?: number;
  snippets?: { name?: string; content?: string }[];
  notes?: string[];
}

const MODE_OPTIONS = [
  { label: 'Forward Auth（网关子请求鉴权）', value: 'FORWARD_AUTH' },
  { label: 'oauth2-proxy 兼容', value: 'OAUTH2_PROXY' },
];

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
];

const ROUTE_STATUS_MAP = {
  ACTIVE: { text: '启用', color: 'success' },
  DISABLED: { text: '停用' },
};

const METHOD_OPTIONS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'].map((value) => ({ label: value, value }));

const HINT_MODE_OPTIONS = [
  { label: 'Nginx', value: 'nginx' },
  { label: 'Traefik', value: 'traefik' },
  { label: 'Envoy', value: 'envoy' },
  { label: '三种都生成', value: '' },
];

function csvOf(list?: string[] | null): string {
  return (list ?? []).join(',');
}

function listCount(list: unknown): string {
  const items = Array.isArray(list) ? list : [];
  return items.length === 0 ? '不限制' : `${items.length} 项（或）`;
}

/**
 * 反向代理路由（Forward Auth 保护范围）。
 *
 * <p>NexusIAM 只回答「准不准过去 + 上游该看到哪些身份头」，不转发任何字节。
 * upstream_url / strip_path 是给网关配置生成器用的描述性元数据。</p>
 *
 * <p>required_roles / required_scopes 是白名单语义：留空 = 只要登录就放行，
 * 不是留空 = 拒绝；多个值之间是「或」。这一点在表单和试算结果里都要写清楚，
 * 否则管理员会把一条本该公开的路径配成谁也进不去。</p>
 */
export default function ProxyRoutesPage() {
  const [fieldsOpen, setFieldsOpen] = useState(false);

  const [simTarget, setSimTarget] = useState<{ row?: ProxyRouteRow; done?: () => void } | null>(null);
  const [simHost, setSimHost] = useState('');
  const [simPath, setSimPath] = useState('/');
  const [simMethod, setSimMethod] = useState('GET');
  const [simUseCurrent, setSimUseCurrent] = useState(true);
  const [simUsername, setSimUsername] = useState('');
  const [simRoles, setSimRoles] = useState('');
  const [simScopes, setSimScopes] = useState('');
  const [simResult, setSimResult] = useState<SimulateResult | null>(null);
  const [simulating, setSimulating] = useState(false);

  const [hintsOpen, setHintsOpen] = useState(false);
  const [hintMode, setHintMode] = useState('nginx');
  const [hints, setHints] = useState<DeployHints | null>(null);
  const [hintsLoading, setHintsLoading] = useState(false);

  const [statsOpen, setStatsOpen] = useState(false);
  const [statsHours, setStatsHours] = useState(24);
  const [stats, setStats] = useState<ForwardAuthStats | null>(null);
  const [statsLoading, setStatsLoading] = useState(false);
  const [statsError, setStatsError] = useState<string | null>(null);

  const closeSim = () => {
    const done = simTarget?.done;
    setSimTarget(null);
    setSimResult(null);
    setSimHost('');
    setSimPath('/');
    setSimUsername('');
    setSimRoles('');
    setSimScopes('');
    setSimUseCurrent(true);
    done?.();
  };

  const runSim = async () => {
    if (!simTarget) {
      return;
    }
    setSimulating(true);
    try {
      const body: Record<string, unknown> = {
        host: simHost.trim() || null,
        path: simPath.trim() || '/',
        method: simMethod,
        useCurrentPrincipal: simUseCurrent,
      };
      if (!simUseCurrent) {
        const split = (raw: string) =>
          raw
            .split(',')
            .map((item) => item.trim())
            .filter((item) => item !== '');
        body.principal = {
          username: simUsername.trim() || null,
          roles: split(simRoles),
          scopes: split(simScopes),
        };
      }
      const url = simTarget.row
        ? `/api/v1/proxy-routes/${simTarget.row.id}/simulate`
        : '/api/v1/proxy-routes/simulate';
      setSimResult(await post<SimulateResult>(url, body));
    } catch {
      // 拦截器已提示
    } finally {
      setSimulating(false);
    }
  };

  const loadHints = async (mode: string) => {
    setHintsLoading(true);
    try {
      setHints(await get<DeployHints>('/forward-auth/deploy-hints', mode === '' ? undefined : { mode }));
    } catch {
      // 拦截器已提示
    } finally {
      setHintsLoading(false);
    }
  };

  const openHints = () => {
    setHintsOpen(true);
    setHints(null);
    void loadHints(hintMode);
  };

  const loadStats = async (hours: number) => {
    setStatsLoading(true);
    setStatsError(null);
    try {
      setStats(await get<ForwardAuthStats>('/forward-auth/stats', { hours }));
    } catch (exception) {
      // 上一次的数字必须一起清掉：窗口选择器此时已经是新值，
      // 旧窗口的统计还挂在上面，读起来就成了「新窗口就这几个数」。
      setStats(null);
      setStatsError(reasonOf(exception));
    } finally {
      setStatsLoading(false);
    }
  };

  const openStats = () => {
    setStatsOpen(true);
    setStats(null);
    setStatsError(null);
    void loadStats(statsHours);
  };

  const fields: CrudField[] = [
    { name: 'name', label: '路由名称', required: true },
    { name: 'mode', label: '模式', type: 'select', options: MODE_OPTIONS, initialValue: 'FORWARD_AUTH', required: true },
    {
      name: 'matchPathPrefix',
      label: '路径前缀',
      required: true,
      tooltip: '必须以 / 开头且不含 ..。多条路由同时命中时取最长前缀',
      placeholder: '/grafana/',
    },
    {
      name: 'matchHost',
      label: '匹配主机',
      tooltip: '留空表示不限主机。填了则只有该 host 的请求才命中这条路由',
      placeholder: 'grafana.example.com',
    },
    {
      name: 'upstreamUrl',
      label: '上游地址',
      span: 24,
      tooltip: 'OAUTH2_PROXY 模式必填。仅作网关配置元数据，本平台不会向它发起任何连接',
      placeholder: 'http://10.0.0.12:3000',
    },
    {
      name: 'appId',
      label: '关联应用',
      tooltip: '按应用名称或 client_id 搜索。留空表示不绑定具体应用；绑定后这条路由归属该应用的授权策略',
      component: <AppSelect placeholder="选择应用，留空 = 不绑定" />,
    },
    {
      name: 'requiredRoles',
      label: '要求角色',
      tooltip: '逗号分隔。白名单语义：留空 = 只要登录就放行；多个值之间是「或」，命中任意一个即通过',
      placeholder: 'ops,dba',
    },
    {
      name: 'requiredScopes',
      label: '要求 scope',
      tooltip: '逗号分隔，语义与要求角色相同',
      placeholder: 'grafana:read',
    },
    { name: 'cookieDomain', label: 'Cookie 域', tooltip: '留空使用会话默认域' },
    {
      name: 'sessionTtlSeconds',
      label: '会话 TTL（秒）',
      type: 'number',
      tooltip: '留空则沿用会话策略的超时设置',
    },
    {
      name: 'passUserHeaders',
      label: '注入标准身份头',
      type: 'switch',
      initialValue: true,
      tooltip: '开启后放行时注入 X-Auth-Request-User / -Email 等 oauth2-proxy 兼容头',
    },
    { name: 'stripPath', label: '转发时剥离前缀', type: 'switch', initialValue: false },
    { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, initialValue: 'ACTIVE' },
    {
      name: 'headerMappings',
      label: '自定义身份头',
      type: 'json',
      jsonShape: 'object',
      span: 24,
      tooltip:
        '每一行是「注入给上游的头名 → 从主体哪个字段取值」。头名必须是合法 HTTP token，且不能是 host / cookie / authorization / x-forwarded-* 这类由网关或协议掌控的保留头；取值字段从下拉框里选，下拉框与保存期校验读的是同一份白名单',
      component: (
        <AttributeMapEditor
          usage={IamFieldUsage.proxyHeader}
          iamSide="value"
          keyLabel="头名（注入给上游）"
          valueLabel="主体字段（取值来源）"
          keyPlaceholder="X-User-Name"
          hint={
            <>
              <div>
                主体上取不到值的字段不会注入这个头（绝不注入空头），上游必须能处理它缺失的情况；
                布尔字段的值恒为 true / false，这个头一定会注入。完整清单见工具栏「身份头字段」。
              </div>
              <div>
                这些头是上游直接采信的身份断言：网关侧必须剥离客户端伪造的同名入站头，
                可直接粘贴的剥离片段见工具栏「网关配置」。
              </div>
            </>
          }
        />
      ),
    },
  ];

  const config: CrudConfig<ProxyRouteRow> = {
    title: '反向代理路由',
    description:
      'Forward Auth 的保护范围。网关把子请求打到 /forward-auth/verify，本平台只回答准不准过去、上游该看到哪些身份头，不转发任何字节。路由删除后该路径不再有命中，verify 会 fail-closed 返回 403。',
    api: '/api/v1/proxy-routes',
    permission: { write: 'sso:write', delete: 'sso:delete' },
    columns: [
      { title: '路由名称', dataIndex: 'name', width: 170 },
      {
        title: '匹配条件',
        dataIndex: 'matchPathPrefix',
        width: 300,
        render: (value, record) => (
          <div>
            <span className="nx-mono">{String(value ?? '-')}</span>
            <div>
              <Hint>{record.matchHost ? `host = ${record.matchHost}` : '不限主机'}</Hint>
            </div>
          </div>
        ),
      },
      {
        title: '模式',
        dataIndex: 'mode',
        width: 140,
        render: (value) => MODE_OPTIONS.find((item) => item.value === value)?.label.split('（')[0] ?? String(value ?? '-'),
      },
      {
        title: '准入条件',
        dataIndex: 'requiredRoles',
        width: 200,
        render: (value, record) => (
          <div>
            <div>
              <Hint>角色</Hint> {listCount(value)}
            </div>
            <div>
              <Hint>scope</Hint> {listCount(record.requiredScopes)}
            </div>
          </div>
        ),
      },
      {
        title: '关联应用',
        dataIndex: 'appName',
        width: 140,
        render: (value, record) => String(value ?? (record.appId == null ? '-' : `应用 ${record.appId}`)),
      },
      {
        title: '身份头',
        dataIndex: 'passUserHeaders',
        width: 140,
        render: (value, record) => {
          const custom = record.headerMappings ? Object.keys(record.headerMappings).length : 0;
          const parts = [value === true ? '标准头' : null, custom > 0 ? `自定义 ${custom}` : null].filter(
            (part) => part !== null,
          );
          return parts.length === 0 ? '不注入' : parts.join(' + ');
        },
      },
      {
        title: '状态',
        dataIndex: 'status',
        width: 90,
        render: (value) => <StatusTag value={value == null ? null : String(value)} map={ROUTE_STATUS_MAP} />,
      },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [
      { name: 'mode', label: '模式', type: 'select', options: MODE_OPTIONS, width: 220 },
      { name: 'matchHost', label: '主机', width: 180 },
      { name: 'matchPathPrefix', label: '路径前缀', width: 180 },
      { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 120 },
    ],
    fields,
    toFormValue: (record) => ({
      ...record,
      requiredRoles: csvOf(record.requiredRoles),
      requiredScopes: csvOf(record.requiredScopes),
    }),
    transform: (values) => {
      const body: Record<string, unknown> = { ...values };
      // 空串会被服务端当成"有一个空元素"的白名单，必须显式置 null 才是不限制
      for (const key of ['requiredRoles', 'requiredScopes', 'matchHost', 'upstreamUrl', 'cookieDomain']) {
        const raw = body[key];
        if (typeof raw === 'string' && raw.trim() === '') {
          body[key] = null;
        } else if (typeof raw === 'string') {
          body[key] = raw.trim();
        }
      }
      // 关联应用是下拉，清空时给的是 undefined；不显式落成 null，这个键会在 JSON 里直接消失，
      // 后端读到的就是「没提交这个字段」而不是「把它清掉」，旧的绑定会原样留在库里
      if (body.appId == null) {
        body.appId = null;
      }
      if (body.sessionTtlSeconds == null) {
        body.sessionTtlSeconds = null;
      }
      return body;
    },
    toolbarExtra: () => (
      <>
        <Button onClick={() => setSimTarget({})}>路径试算</Button>
        <Button onClick={openStats}>放行统计</Button>
        <Button onClick={openHints}>网关配置</Button>
        <Button onClick={() => setFieldsOpen(true)}>身份头字段</Button>
      </>
    ),
    actions: [
      {
        key: 'simulate',
        label: '试算',
        // 与线上判定共用同一份代码，返回一个到弹窗关闭才 resolve 的 Promise，CrudPage 会 await 后再刷新
        run: (record) =>
          new Promise<void>((resolve) => {
            setSimTarget({ row: record, done: resolve });
            setSimPath(record.matchPathPrefix ?? '/');
            setSimHost(record.matchHost ?? '');
          }),
      },
    ],
    detailExtra: (record) => [
      { label: '路由 ID', value: record.id },
      { label: '租户 ID', value: record.tenantId },
      { label: '上游地址', value: record.upstreamUrl },
      { label: '剥离前缀', value: record.stripPath === true ? '是' : '否' },
      { label: 'Cookie 域', value: record.cookieDomain },
      { label: '会话 TTL', value: record.sessionTtlSeconds == null ? undefined : `${record.sessionTtlSeconds} 秒` },
      { label: '创建时间', value: record.createdAt },
      { label: '要求角色', value: <TagList values={record.requiredRoles} /> },
      { label: '要求 scope', value: <TagList values={record.requiredScopes} /> },
    ],
  };

  return (
    <>
      <CrudPage<ProxyRouteRow> {...config} />

      <Modal
        title={simTarget?.row ? `路径试算 · ${simTarget.row.name ?? ''}` : '路径试算（不指定路由）'}
        open={simTarget !== null}
        onCancel={closeSim}
        width={880}
        destroyOnHidden
        mask={{ closable: false }}
        footer={null}
      >
        <Alert
          type="info"
          showIcon
          title="与线上判定共用同一份代码"
          description="试算走的就是 /forward-auth/verify 用的那一个 evaluate 方法，不是另写一套看起来一样的模拟逻辑。试算不写审计、不计入统计。"
          style={{ marginBottom: 14 }}
        />
        <Space orientation="vertical" style={{ width: '100%' }} size={12}>
          <Space wrap size={8}>
            <Input
              style={{ width: 240 }}
              addonBefore="Host"
              value={simHost}
              onChange={(event) => setSimHost(event.target.value)}
              placeholder="grafana.example.com"
            />
            <Input
              style={{ width: 300 }}
              addonBefore="Path"
              className="nx-mono"
              value={simPath}
              onChange={(event) => setSimPath(event.target.value)}
              placeholder="/grafana/dashboards"
            />
            <Select style={{ width: 120 }} options={METHOD_OPTIONS} value={simMethod} onChange={setSimMethod} />
            <Button type="primary" loading={simulating} onClick={() => void runSim()}>
              试算
            </Button>
          </Space>
          <div>
            <Space size={8}>
              <Switch checked={simUseCurrent} onChange={setSimUseCurrent} />
              <span>用我自己的登录身份试算</span>
            </Space>
            {!simUseCurrent ? (
              <div style={{ marginTop: 10 }}>
                <Hint>关闭后按下面合成的主体试算；三项全留空即按匿名试算，这时才能观察到跨租户路由并列命中导致的 AMBIGUOUS_ROUTE。</Hint>
                <Space wrap size={8} style={{ marginTop: 8 }}>
                  <Input
                    style={{ width: 200 }}
                    addonBefore="用户名"
                    value={simUsername}
                    onChange={(event) => setSimUsername(event.target.value)}
                  />
                  <Input
                    style={{ width: 240 }}
                    addonBefore="角色"
                    value={simRoles}
                    onChange={(event) => setSimRoles(event.target.value)}
                    placeholder="逗号分隔"
                  />
                  <Input
                    style={{ width: 240 }}
                    addonBefore="scope"
                    value={simScopes}
                    onChange={(event) => setSimScopes(event.target.value)}
                    placeholder="逗号分隔"
                  />
                </Space>
              </div>
            ) : null}
          </div>
        </Space>

        {simResult ? (
          <div style={{ marginTop: 18 }}>
            <Alert
              type={simResult.allowed ? 'success' : 'warning'}
              showIcon
              title={`${simResult.allowed ? '放行' : '拒绝'} · HTTP ${simResult.httpStatus ?? '-'} · ${simResult.reasonCode ?? '-'}`}
              description={simResult.reasonMessage ?? undefined}
            />
            {simResult.matchesRequestedRoute === false ? (
              <Alert
                style={{ marginTop: 10 }}
                type="warning"
                showIcon
                title="命中的不是你指定的这条路由"
                description="另一条更长前缀的路由抢走了这次匹配。很多「配置没生效」的问题都是这个原因。"
              />
            ) : null}
            {simResult.loginRedirectUrl ? (
              <div style={{ marginTop: 10 }}>
                <Hint>未认证时会重定向到</Hint>
                <div className="nx-mono" style={{ wordBreak: 'break-all' }}>
                  {simResult.loginRedirectUrl}
                </div>
              </div>
            ) : null}
            <div style={{ marginTop: 14 }}>
              <KeyValue
                columns={2}
                items={[
                  { label: '试算身份', value: simResult.simulatedAs },
                  { label: '租户解析', value: simResult.tenantResolution },
                  { label: '租户 ID', value: simResult.tenantId },
                  {
                    label: '命中路由',
                    value: simResult.route ? `${simResult.route.name ?? '-'}（${simResult.route.matchPathPrefix ?? '-'}）` : undefined,
                  },
                ]}
              />
            </div>
            <div style={{ marginTop: 14 }}>
              <Hint>角色 / scope 命中明细</Hint>
              <div style={{ marginTop: 6 }}>
                <Space wrap size={4}>
                  {(simResult.matchedRoles ?? []).map((role) => (
                    <ToneTag key={`mr-${role}`} tone="success" className="nx-mono">
                      角色 {role}
                    </ToneTag>
                  ))}
                  {(simResult.missingRoles ?? []).map((role) => (
                    <ToneTag key={`xr-${role}`} tone="error" className="nx-mono">
                      缺角色 {role}
                    </ToneTag>
                  ))}
                  {(simResult.matchedScopes ?? []).map((scope) => (
                    <ToneTag key={`ms-${scope}`} tone="success" className="nx-mono">
                      scope {scope}
                    </ToneTag>
                  ))}
                  {(simResult.missingScopes ?? []).map((scope) => (
                    <ToneTag key={`xs-${scope}`} tone="error" className="nx-mono">
                      缺 scope {scope}
                    </ToneTag>
                  ))}
                  {(simResult.matchedRoles ?? []).length +
                    (simResult.missingRoles ?? []).length +
                    (simResult.matchedScopes ?? []).length +
                    (simResult.missingScopes ?? []).length ===
                  0 ? <Hint>该路由没有配置角色或 scope 要求</Hint> : null}
                </Space>
              </div>
            </div>
            <div style={{ marginTop: 14 }}>
              <Hint>判定轨迹</Hint>
              <ol style={{ margin: '6px 0 0', paddingLeft: 20, fontSize: 13 }}>
                {(simResult.evaluationPath ?? []).map((step, index) => (
                  <li key={index}>{step}</li>
                ))}
              </ol>
            </div>
            <div style={{ marginTop: 14 }}>
              <Hint>放行时注入的身份头</Hint>
              <div style={{ marginTop: 6 }}>
                <DataTable<HeaderEntry>
                  size="small"
                  rowKey={(entry) => `${entry.name ?? ''}-${entry.field ?? ''}`}
                  source={{ records: simResult.injectedHeaders ?? [], loading: false, pagination: false }}
                  locale={{ emptyText: <span className="nx-faint">不注入任何身份头</span> }}
                  columns={[
                    { title: '头名', dataIndex: 'name', render: (value) => <span className="nx-mono">{String(value ?? '-')}</span> },
                    { title: '来源字段', dataIndex: 'field', render: (value) => <span className="nx-mono">{String(value ?? '-')}</span> },
                    { title: '类型', dataIndex: 'source', width: 100 },
                    {
                      title: '试算值',
                      dataIndex: 'value',
                      render: (value) => <span className="nx-mono">{String(value ?? '-')}</span>,
                    },
                  ]}
                />
              </div>
            </div>
            {(simResult.ambiguousRoutes ?? []).length > 0 ? (
              <div style={{ marginTop: 14 }}>
                <Hint>并列命中的路由（跨租户歧义）</Hint>
                <div style={{ marginTop: 6 }}>
                  <TagList values={(simResult.ambiguousRoutes ?? []).map((item) => `${item.name ?? item.id}（租户 ${item.tenantId ?? '-'}）`)} />
                </div>
              </div>
            ) : null}
            {(simResult.warnings ?? []).length > 0 ? (
              <Alert
                style={{ marginTop: 14 }}
                type="warning"
                showIcon
                title="警告"
                description={
                  <ul style={{ margin: 0, paddingLeft: 18 }}>
                    {(simResult.warnings ?? []).map((item, index) => (
                      <li key={index}>{item}</li>
                    ))}
                  </ul>
                }
              />
            ) : null}
            {(simResult.securityNotes ?? []).length > 0 ? (
              <Alert
                style={{ marginTop: 10 }}
                type="info"
                showIcon
                title="安全提示"
                description={
                  <ul style={{ margin: 0, paddingLeft: 18 }}>
                    {(simResult.securityNotes ?? []).map((item, index) => (
                      <li key={index}>{item}</li>
                    ))}
                  </ul>
                }
              />
            ) : null}
          </div>
        ) : null}
      </Modal>

      <Modal
        title="网关配置片段"
        open={hintsOpen}
        onCancel={() => setHintsOpen(false)}
        footer={<Button onClick={() => setHintsOpen(false)}>关闭</Button>}
        width={900}
        destroyOnHidden
      >
        <Space wrap size={8} style={{ marginBottom: 12 }}>
          <Select
            style={{ width: 180 }}
            options={HINT_MODE_OPTIONS}
            value={hintMode}
            onChange={(value) => {
              setHintMode(value);
              void loadHints(value);
            }}
          />
          <Button loading={hintsLoading} onClick={() => void loadHints(hintMode)}>
            重新生成
          </Button>
          <Hint>基于当前租户启用中的 {hints?.routeCount ?? 0} 条路由生成</Hint>
        </Space>
        <Alert
          type="error"
          showIcon
          title="必须剥离客户端伪造的入站身份头"
          description="生成的片段里已经包含剥离逻辑。如果自己在网关上手写配置，须完整采用该段配置 —— 否则任何人都能带一个 X-Auth-Request-User 头冒充别人访问上游。"
          style={{ marginBottom: 14 }}
        />
        {hints ? (
          <>
            <KeyValue
              columns={2}
              items={[
                { label: 'IAM 基地址', value: <span className="nx-mono">{hints.iamBaseUrl}</span> },
                { label: 'verify 端点', value: <span className="nx-mono">{hints.verifyEndpoint}</span> },
                { label: 'oauth2 auth 端点', value: <span className="nx-mono">{hints.oauth2AuthEndpoint}</span> },
                { label: '登录重定向约定', value: <span className="nx-mono">{hints.loginRedirectContract}</span> },
                { label: '需要剥离的断言头', value: <TagList values={hints.assertionHeaders} max={8} /> },
              ]}
            />
            {(hints.snippets ?? []).map((snippet) => (
              <div key={snippet.name ?? ''} style={{ marginTop: 16 }}>
                <Hint>{snippet.name}</Hint>
                <pre
                  className="nx-mono"
                  style={{
                    margin: '6px 0 0',
                    padding: 12,
                    background: 'var(--nx-fill)',
                    border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
                    borderRadius: 'var(--nx-radius, 0px)',
                    fontSize: 12,
                    lineHeight: 1.6,
                    maxHeight: 320,
                    overflow: 'auto',
                    whiteSpace: 'pre-wrap',
                    wordBreak: 'break-all',
                  }}
                >
                  {snippet.content ?? ''}
                </pre>
              </div>
            ))}
            {(hints.notes ?? []).length > 0 ? (
              <div style={{ marginTop: 16 }}>
                <Hint>说明</Hint>
                <ul style={{ margin: '6px 0 0', paddingLeft: 20, fontSize: 13 }}>
                  {(hints.notes ?? []).map((note, index) => (
                    <li key={index}>{note}</li>
                  ))}
                </ul>
              </div>
            ) : null}
            {(hints.securityWarnings ?? []).length > 0 ? (
              <Alert
                style={{ marginTop: 14 }}
                type="warning"
                showIcon
                title="安全检查项"
                description={
                  <ul style={{ margin: 0, paddingLeft: 18 }}>
                    {(hints.securityWarnings ?? []).map((item, index) => (
                      <li key={index}>{item}</li>
                    ))}
                  </ul>
                }
              />
            ) : null}
            {hints.snippetRouteLimit != null && (hints.routeCount ?? 0) > hints.snippetRouteLimit ? (
              <Alert
                style={{ marginTop: 10 }}
                type="info"
                showIcon
                title={`路由数超过 ${hints.snippetRouteLimit}，片段里只列出前 ${hints.snippetRouteLimit} 条`}
              />
            ) : null}
          </>
        ) : null}
      </Modal>

      <Modal
        title="放行 / 拒绝统计"
        open={statsOpen}
        onCancel={() => setStatsOpen(false)}
        footer={<Button onClick={() => setStatsOpen(false)}>关闭</Button>}
        width={860}
        destroyOnHidden
      >
        <Space wrap size={8} style={{ marginBottom: 12 }}>
          <InputNumber
            min={1}
            max={72}
            value={statsHours}
            onChange={(value) => setStatsHours(value ?? 24)}
            suffix="小时"
            style={{ width: 160 }}
          />
          <Button loading={statsLoading} onClick={() => void loadStats(statsHours)}>
            查询
          </Button>
          <Hint>放行事件不逐条写审计，而是在这里按「小时 × 租户 × 路由 × 用户」聚合呈现</Hint>
        </Space>
        {statsError ? (
          <Alert
            type="error"
            showIcon
            title="统计数据读取失败"
            description="下面的表格是空的并不表示窗口内没有流量，先把原因看完再重试。"
            action={
              <Button size="small" danger onClick={() => void loadStats(statsHours)}>
                重试
              </Button>
            }
            style={{ marginBottom: 12 }}
          />
        ) : null}
        {stats && !stats.redisAvailable ? (
          <Alert type="warning" showIcon title="Redis 不可用，统计数据已降级" description={stats.note ?? undefined} style={{ marginBottom: 12 }} />
        ) : null}
        {stats ? (
          <>
            <MetricGrid
              items={[
                { label: `统计窗口`, value: `${stats.windowHours ?? statsHours} 小时` },
                { label: '放行', value: stats.allowed ?? 0 },
                { label: '拒绝', value: stats.denied ?? 0, tone: (stats.denied ?? 0) > 0 ? 'warning' : undefined },
              ]}
            />
            <Typography.Title level={5} style={{ marginTop: 20, fontSize: 14 }}>
              按路由
            </Typography.Title>
            <DataTable
              size="small"
              rowKey={(row) => `${row.tenantId ?? ''}-${row.routeId ?? ''}`}
              source={{ records: stats.byRoute ?? [], loading: statsLoading, pagination: false }}
              locale={{ emptyText: <span className="nx-faint">窗口内没有命中记录</span> }}
              columns={[
                { title: '路由', dataIndex: 'routeName', render: (value, row) => String(value ?? `路由 ${row.routeId ?? '-'}`) },
                { title: '租户', dataIndex: 'tenantId', width: 90 },
                { title: '放行', dataIndex: 'allowed', width: 100 },
                { title: '拒绝', dataIndex: 'denied', width: 100 },
              ]}
            />
            <Typography.Title level={5} style={{ marginTop: 20, fontSize: 14 }}>
              按拒绝原因
            </Typography.Title>
            <DataTable
              size="small"
              rowKey={(row) => `${row.tenantId ?? ''}-${row.reason ?? ''}`}
              source={{ records: stats.byDenyReason ?? [], loading: statsLoading, pagination: false }}
              locale={{ emptyText: <span className="nx-faint">窗口内没有拒绝的记录</span> }}
              columns={[
                { title: '原因', dataIndex: 'reason', render: (value) => <span className="nx-mono">{String(value ?? '-')}</span> },
                { title: '次数', dataIndex: 'count', width: 100 },
              ]}
            />
            <Typography.Title level={5} style={{ marginTop: 20, fontSize: 14 }}>
              按小时
            </Typography.Title>
            <DataTable
              size="small"
              rowKey={(row) => row.hour ?? ''}
              source={{ records: stats.hourly ?? [], loading: statsLoading, pagination: false }}
              scroll={{ x: 'max-content', y: 220 }}
              locale={{ emptyText: <span className="nx-faint">窗口内没有数据</span> }}
              columns={[
                { title: '小时', dataIndex: 'hour', render: (value) => <span className="nx-mono">{String(value ?? '-')}</span> },
                { title: '放行', dataIndex: 'allowed', width: 100 },
                { title: '拒绝', dataIndex: 'denied', width: 100 },
              ]}
            />
          </>
        ) : null}
      </Modal>

      <Modal
        title="可映射的身份头字段"
        open={fieldsOpen}
        onCancel={() => setFieldsOpen(false)}
        footer={<Button onClick={() => setFieldsOpen(false)}>关闭</Button>}
        width={860}
        destroyOnHidden
      >
        <PrincipalFieldReference />
      </Modal>
    </>
  );
}

/**
 * 「可映射的身份头字段」速查表。
 *
 * 词表取自字段目录的 proxyHeader 用途，也就是 {@code ForwardAuthPrincipalField} 该白名单本身：
 * 表单里的下拉框、保存期校验与这张表读的是同一份清单，所以这里不会出现
 * 「表里列了、保存时被拒」或反过来的情况。
 *
 * 加载失败必须把原因摆出来而不是一张空表：空表读起来像「本平台没有可映射的字段」，
 * 而真相通常是无权限或接口不通，两者要做的事完全相反。
 */
function PrincipalFieldReference() {
  const { options, loading, error, reload } = useIamFields(IamFieldUsage.proxyHeader);

  if (error) {
    return (
      <Alert
        type="error"
        showIcon
        title="身份头字段清单加载失败"
        description={error}
        action={
          <Button size="small" danger onClick={reload}>
            重试
          </Button>
        }
      />
    );
  }

  return (
    <>
      <Hint>
        自定义身份头的取值字段必须是下面这些字段码之一，写了白名单外的字段保存时会被拒绝。
        这些头是发给上游应用的可信身份断言：主体上取不到值的字段不会注入该头（绝不注入空头），
        上游必须能处理它缺失的情况。
      </Hint>
      <div style={{ marginTop: 12 }}>
        <DataTable<IamFieldOption>
          size="small"
          rowKey={(row) => row.name}
          source={{ records: options, loading, pagination: false }}
          scroll={{ x: 'max-content', y: 400 }}
          locale={{ emptyText: <span className="nx-faint">该用途下没有可选字段</span> }}
          columns={[
            {
              title: '字段码',
              dataIndex: 'name',
              width: 190,
              render: (value) => <span className="nx-mono">{String(value ?? '-')}</span>,
            },
            { title: '中文名', dataIndex: 'label', width: 130 },
            { title: '分组', dataIndex: 'group', width: 110 },
            {
              title: '落点说明',
              dataIndex: 'hint',
              render: (_value, row) => <span className="nx-muted">{describeIamField(row)}</span>,
            },
          ]}
        />
      </div>
    </>
  );
}
