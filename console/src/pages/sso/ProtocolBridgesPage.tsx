import { useEffect, useState } from 'react';
import { Select } from 'antd';
import { get, type PageResult } from '@/api/client';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { Hint, StatusTag } from '@/components/ui';

/** com.nexusiam.sso.cas.vo.ProtocolBridgeVO；appName / upstreamIdpName 由服务端补齐 */
interface BridgeRow {
  id: number;
  tenantId?: number;
  name?: string;
  appId?: number;
  appName?: string | null;
  appProtocol?: string | null;
  upstreamIdpId?: number;
  upstreamIdpCode?: string | null;
  upstreamIdpName?: string | null;
  downstreamProtocol?: string;
  upstreamProtocol?: string;
  claimMapping?: Record<string, unknown> | null;
  status?: string;
  createdAt?: string;
  updatedAt?: string;
}

/** GET /api/v1/protocol-bridges/upstream-idps 的元素，com.nexusiam.sso.cas.vo.UpstreamIdpOptionVO */
interface UpstreamOption {
  id: number;
  code?: string;
  name?: string;
  type?: string;
  status?: string;
}

interface AppOption {
  id: number;
  code?: string;
  name?: string;
  protocol?: string;
}

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
];

const BRIDGE_STATUS_MAP = {
  ACTIVE: { text: '启用', color: 'success' },
  DISABLED: { text: '停用' },
};

/** 协议字段是自由文本（≤16 字符，服务端统一转大写），这里给出实际在用的几个常见值 */
const PROTOCOL_OPTIONS = [
  { label: 'CAS', value: 'CAS' },
  { label: 'OIDC', value: 'OIDC' },
  { label: 'SAML2', value: 'SAML2' },
  { label: 'JWT', value: 'JWT' },
  { label: 'OAUTH2', value: 'OAUTH2' },
  { label: 'LDAP', value: 'LDAP' },
  { label: 'DINGTALK', value: 'DINGTALK' },
  { label: 'FEISHU', value: 'FEISHU' },
  { label: 'WECOM', value: 'WECOM' },
];

function claimCount(value: unknown): string {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const size = Object.keys(value).length;
    return size === 0 ? '透传' : `${size} 条改名规则`;
  }
  return '透传';
}

/**
 * 协议转换网关。
 *
 * <p>下游应用只支持 CAS、上游身份源只提供 OIDC claim 时，属性名不一致会静默丢失字段。
 * 这里登记一条改名规则，服务端在签发断言前把上游 claim 转换为下游所需的属性名。
 * 没有规则时属性原样透传，因此「停用」和「删除」的效果都是透传，不会阻断登录。</p>
 *
 * <p>claim 改名规则刻意<b>不</b>接 IAM 字段下拉框：映射的两侧都不是 IAM 自身的字段，
 * 键是下游应用期望收到的属性名、值是上游身份源实际发出的 claim 名，两份词表均由对端
 * 外部系统定义，IAM 字段目录中不存在也不应存在它们。提供词表不匹配的下拉框比自由文本更差：
 * 它暗示「可选的即后端识别的」，而这里后端识别的只有「上游实际发出的内容」。
 * 与字段目录唯一的交点在反方向：启用规则产出的目标名（键）会被
 * {@code ProtocolBridgeService.bridgedClaimNames} 并入 CAS 服务属性释放的可选词表，
 * 该部分属于 CAS 服务页面。</p>
 */
export default function ProtocolBridgesPage() {
  const [apps, setApps] = useState<AppOption[]>([]);
  const [idps, setIdps] = useState<UpstreamOption[]>([]);

  useEffect(() => {
    // 选择器数据拉不到时降级为手填 ID，不能让整个页面开不了表单
    void get<PageResult<AppOption>>('/api/v1/apps', { pageNum: 1, pageSize: 200 }, { silent: true })
      .then((page) => setApps(page?.records ?? []))
      .catch(() => setApps([]));
    void get<UpstreamOption[]>('/api/v1/protocol-bridges/upstream-idps', undefined, { silent: true })
      .then((list) => setIdps(list ?? []))
      .catch(() => setIdps([]));
  }, []);

  const appOptions = apps.map((app) => ({
    label: `${app.name ?? '-'}（${app.code ?? app.id} · ${app.protocol ?? '-'}）`,
    value: app.id,
  }));

  const idpOptions = idps.map((idp) => ({
    label: `${idp.name ?? '-'}（${idp.code ?? idp.id} · ${idp.type ?? '-'}）`,
    value: idp.id,
  }));

  const fields: CrudField[] = [
    { name: 'name', label: '规则名称', required: true, tooltip: '同一对（应用，上游身份源）只能有一条规则' },
    {
      name: 'status',
      label: '状态',
      type: 'select',
      options: STATUS_OPTIONS,
      initialValue: 'ACTIVE',
    },
    {
      name: 'appId',
      label: '下游应用',
      required: true,
      tooltip: apps.length === 0 ? '应用列表拉取失败，可直接填写应用 ID' : undefined,
      component: (
        <Select
          showSearch
          allowClear
          optionFilterProp="label"
          placeholder={apps.length === 0 ? '填写应用 ID' : '选择应用'}
          options={appOptions}
        />
      ),
    },
    {
      name: 'upstreamIdpId',
      label: '上游身份源',
      required: true,
      tooltip: idps.length === 0 ? '上游身份源列表拉取失败，可直接填写 ID' : undefined,
      component: (
        <Select
          showSearch
          allowClear
          optionFilterProp="label"
          placeholder={idps.length === 0 ? '填写身份源 ID' : '选择上游身份源'}
          options={idpOptions}
        />
      ),
    },
    {
      name: 'downstreamProtocol',
      label: '下游协议',
      type: 'select',
      options: PROTOCOL_OPTIONS,
      initialValue: 'CAS',
      tooltip: '留空按 CAS 处理。服务端统一转大写后存库',
    },
    {
      name: 'upstreamProtocol',
      label: '上游协议',
      type: 'select',
      options: PROTOCOL_OPTIONS,
      tooltip: '留空则取上游身份源自身的 type',
    },
    {
      name: 'claimMapping',
      label: 'claim 改名规则',
      type: 'json',
      jsonShape: 'object',
      span: 24,
      tooltip:
        'JSON 对象：键是下游应用期望收到的属性名，值是上游身份源实际发出的 claim 名——两侧都是对端协议的名字、'
        + '不是 IAM 自己的字段，所以这里刻意不提供字段下拉框。值可以是单个候选（字符串）、多个候选（字符串数组，'
        + '按顺序取第一个非空）、或 {"source":"…","default":"…"} 形式；候选全都取不到值又没有 default 时，'
        + '该属性整个不会下发。没被映射引用的上游 claim 原样透传；下游是 CAS 时，键会自动进入'
        + '「CAS 服务 → 属性释放」的可选词表',
      placeholder: '{"uid":"preferred_username","mail":"email","cn":["displayName","nickname"]}',
    },
  ];

  const config: CrudConfig<BridgeRow> = {
    title: '协议转换网关',
    description:
      '下游应用协议与上游身份源协议不一致时的 claim 改名规则。没有命中规则时属性原样透传，不会阻断登录。',
    api: '/api/v1/protocol-bridges',
    permission: { write: 'sso:write', delete: 'sso:delete' },
    columns: [
      { title: '规则名称', dataIndex: 'name', width: 180 },
      {
        title: '下游应用',
        dataIndex: 'appName',
        width: 220,
        render: (value, record) => (
          <div>
            <div>{String(value ?? `应用 ${record.appId ?? '-'}`)}</div>
            <Hint>{record.appProtocol ?? '-'}</Hint>
          </div>
        ),
      },
      {
        title: '上游身份源',
        dataIndex: 'upstreamIdpName',
        width: 220,
        render: (value, record) => (
          <div>
            <div>{String(value ?? `身份源 ${record.upstreamIdpId ?? '-'}`)}</div>
            <Hint>
              <span className="nx-mono">{record.upstreamIdpCode ?? '-'}</span>
            </Hint>
          </div>
        ),
      },
      {
        title: '协议方向',
        dataIndex: 'downstreamProtocol',
        width: 160,
        render: (value, record) => (
          <span className="nx-mono">
            {record.upstreamProtocol ?? '-'} → {String(value ?? '-')}
          </span>
        ),
      },
      { title: '改名规则', dataIndex: 'claimMapping', width: 130, render: claimCount },
      {
        title: '状态',
        dataIndex: 'status',
        width: 90,
        render: (value) => <StatusTag value={value == null ? null : String(value)} map={BRIDGE_STATUS_MAP} />,
      },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [
      { name: 'appId', label: '下游应用', type: 'select', options: appOptions, width: 240 },
      { name: 'upstreamIdpId', label: '上游身份源', type: 'select', options: idpOptions, width: 240 },
      { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 120 },
    ],
    fields,
    detailExtra: (record) => [
      { label: '规则 ID', value: record.id },
      { label: '租户 ID', value: record.tenantId },
      { label: '应用 ID', value: record.appId },
      { label: '上游身份源 ID', value: record.upstreamIdpId },
      { label: '创建时间', value: record.createdAt },
    ],
  };

  return <CrudPage<BridgeRow> {...config} />;
}
