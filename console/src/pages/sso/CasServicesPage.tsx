import { useState } from 'react';
import { Alert, Button, Input, Modal, Space } from 'antd';
import { post } from '@/api/client';
import { IamFieldUsage } from '@/api/meta';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { AttributeMapEditor } from '@/components/FieldMappingEditor';
import { Hint, KeyValue, StatusTag } from '@/components/ui';
import { useSession } from '@/store/session';

/** com.nexusiam.sso.cas.vo.CasServiceVO */
interface CasServiceRow {
  id: number;
  tenantId?: number;
  name?: string;
  serviceUrlPattern?: string;
  protocolVersion?: string;
  logoutUrl?: string | null;
  /** 字符串数组表示同名释放，对象表示 CAS 属性名 → 源属性名 */
  attributeRelease?: string[] | Record<string, string> | null;
  allowedProxies?: string[] | null;
  status?: string;
  createdAt?: string;
  updatedAt?: string;
}

/** POST /{id}/validate-url 的返回，com.nexusiam.sso.cas.vo.CasServiceUrlCheckVO */
interface UrlCheck {
  matched?: boolean;
  serviceUrl?: string;
  serviceId?: number | null;
  serviceName?: string | null;
  matchedPattern?: string | null;
  protocolVersion?: string | null;
  reason?: string | null;
  candidateCount?: number;
}

const VERSION_OPTIONS = [
  { label: 'CAS 1.0（纯文本 /cas/validate）', value: '1.0' },
  { label: 'CAS 2.0（XML /cas/serviceValidate，无属性）', value: '2.0' },
  { label: 'CAS 3.0（XML /cas/p3/serviceValidate，带属性）', value: '3.0' },
];

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
];

const CAS_STATUS_MAP = {
  ACTIVE: { text: '启用', color: 'success' },
  DISABLED: { text: '停用' },
};

/** CasController 实际暴露的协议端点，管理员要复制进 CAS 客户端配置 */
const CAS_ENDPOINTS = [
  { label: '登录', value: '/cas/login' },
  { label: '登出（GET 前端跳转 / POST 后端提交）', value: '/cas/logout' },
  { label: 'CAS 1.0 票据校验', value: '/cas/validate' },
  { label: 'CAS 2.0 票据校验', value: '/cas/serviceValidate' },
  { label: 'CAS 3.0 票据校验（带属性）', value: '/cas/p3/serviceValidate' },
  { label: '代理票据校验', value: '/cas/proxyValidate' },
  { label: '换取代理票据 PGT', value: '/cas/proxy' },
];

const fields: CrudField[] = [
  { name: 'name', label: '服务名称', required: true, tooltip: '租户内唯一' },
  {
    name: 'protocolVersion',
    label: '协议版本',
    type: 'select',
    options: VERSION_OPTIONS,
    initialValue: '3.0',
    tooltip: '实际响应格式由客户端调用的端点决定，这里登记的版本用于管理侧提示与审计标记',
  },
  {
    name: 'serviceUrlPattern',
    label: 'service 匹配正则',
    required: true,
    span: 24,
    tooltip: '全匹配语义（整串必须匹配）。保存时服务端会当场编译并做回溯探针校验，写得太宽会被拒绝',
    placeholder: '^https://wiki\\.example\\.com(:\\d+)?/.*$',
  },
  {
    name: 'logoutUrl',
    label: '单点登出回调地址',
    span: 24,
    tooltip: 'back-channel 登出通知会 POST 到这个地址，必须是 http/https URL',
    placeholder: 'https://wiki.example.com/cas/back-channel-logout',
  },
  {
    name: 'attributeRelease',
    label: '属性释放白名单',
    // 不给 jsonShape：后端同时接受字符串数组（同名释放）与对象（改名释放），
    // 声明成 'object' 会在浏览器里先拒绝一份合法的存量配置
    type: 'json',
    span: 24,
    tooltip:
      '每一行是「下发给 CAS 客户端的属性名 → 从主体哪个属性取值」。存量配置若写成字符串数组 ["username","email"]（同名释放）也能直接按行编辑，保存时会写成对象形态 {"username":"username"}，后端两种读法一致',
    component: (
      <AttributeMapEditor
        usage={IamFieldUsage.casAttribute}
        iamSide="value"
        acceptsNameList
        keyLabel="CAS 属性名（下发给客户端）"
        valueLabel="源属性（取值来源）"
        keyPlaceholder="如 uid、mail"
        hint={
          <>
            <div>
              默认不释放任何属性
            </div>
          </>
        }
      />
    ),
  },
  {
    name: 'allowedProxies',
    label: '代理白名单（pgtUrl）',
    type: 'json',
    jsonShape: 'array',
    span: 24,
    tooltip: 'JSON 字符串数组。允许哪些 pgtUrl 换取代理票据，留空表示不支持代理认证',
    placeholder: '["https://portal.example.com/"]',
  },
  { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, initialValue: 'ACTIVE' },
];

function attributeCount(value: unknown): string {
  if (Array.isArray(value)) {
    return `${value.length} 项（同名）`;
  }
  if (value && typeof value === 'object') {
    return `${Object.keys(value).length} 项（改名）`;
  }
  return '不释放';
}

/**
 * CAS 服务注册表。
 *
 * <p>票据校验时 service 参数必须命中这里某条正则，命不中一律返回
 * UNAUTHORIZED_SERVICE 且绝不重定向 —— 所以「试匹配」是这一页最该用的按钮，
 * 正则写错的表现是客户端拿不到票据，而不是这里报错。</p>
 */
export default function CasServicesPage() {
  const { hasPermission } = useSession();
  const canWrite = hasPermission('sso:write');

  const [checkTarget, setCheckTarget] = useState<{ row: CasServiceRow; done: () => void } | null>(null);
  const [serviceUrl, setServiceUrl] = useState('');
  const [checking, setChecking] = useState(false);
  const [checkResult, setCheckResult] = useState<UrlCheck | null>(null);
  const [endpointsOpen, setEndpointsOpen] = useState(false);

  const closeCheck = () => {
    const done = checkTarget?.done;
    setCheckTarget(null);
    setServiceUrl('');
    setCheckResult(null);
    done?.();
  };

  const runCheck = async () => {
    if (!checkTarget || serviceUrl.trim() === '') {
      return;
    }
    setChecking(true);
    try {
      // 后端是 @RequestParam，必须走查询串而不是请求体
      const result = await post<UrlCheck>(
        `/api/v1/cas-services/${checkTarget.row.id}/validate-url?service=${encodeURIComponent(serviceUrl.trim())}`,
      );
      setCheckResult(result);
    } catch {
      // 拦截器已提示
    } finally {
      setChecking(false);
    }
  };

  const config: CrudConfig<CasServiceRow> = {
    title: 'CAS 服务',
    description:
      'CAS 客户端注册表。service 参数必须命中下面某条正则才会发票',
    api: '/api/v1/cas-services',
    permission: { write: 'sso:write', delete: 'sso:delete' },
    columns: [
      { title: '服务名称', dataIndex: 'name', width: 180 },
      {
        title: 'service 正则',
        dataIndex: 'serviceUrlPattern',
        width: 340,
        render: (value) => <span className="nx-mono">{String(value ?? '-')}</span>,
      },
      { title: '版本', dataIndex: 'protocolVersion', width: 80 },
      {
        title: '属性释放',
        dataIndex: 'attributeRelease',
        width: 130,
        render: attributeCount,
      },
      {
        title: '代理白名单',
        dataIndex: 'allowedProxies',
        width: 110,
        render: (value) => (Array.isArray(value) && value.length > 0 ? `${value.length} 条` : '不支持代理'),
      },
      {
        title: '登出回调',
        dataIndex: 'logoutUrl',
        width: 260,
        render: (value) =>
          value == null || value === '' ? <span className="nx-faint">未配置</span> : <span className="nx-mono">{String(value)}</span>,
      },
      {
        title: '状态',
        dataIndex: 'status',
        width: 90,
        render: (value) => <StatusTag value={value == null ? null : String(value)} map={CAS_STATUS_MAP} />,
      },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [
      { name: 'protocolVersion', label: '协议版本', type: 'select', options: VERSION_OPTIONS, width: 260 },
      { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 120 },
    ],
    fields,
    toolbarExtra: () => (
      <Button onClick={() => setEndpointsOpen(true)}>CAS 端点</Button>
    ),
    actions: canWrite
      ? [
          {
            key: 'validate-url',
            label: '试匹配',
            permission: 'sso:write',
            run: (record) =>
              new Promise<void>((resolve) => {
                setCheckTarget({ row: record, done: resolve });
              }),
          },
        ]
      : [],
    detailExtra: (record) => [
      { label: '服务 ID', value: record.id },
      { label: '租户 ID', value: record.tenantId },
      { label: '创建时间', value: record.createdAt },
    ],
  };

  return (
    <>
      <CrudPage<CasServiceRow> {...config} />

      <Modal
        title={`试匹配 service URL · ${checkTarget?.row.name ?? ''}`}
        open={checkTarget !== null}
        onCancel={closeCheck}
        width={720}
        destroyOnHidden
        mask={{ closable: false }}
        footer={null}
      >
        <Alert
          type="info"
          showIcon
          title="回调地址验证正则"
          description=""
          style={{ marginBottom: 14 }}
        />
        <Input
          className="nx-mono"
          value={serviceUrl}
          onChange={(event) => setServiceUrl(event.target.value)}
          onPressEnter={() => void runCheck()}
          placeholder="https://wiki.example.com/login/cas"
        />
        <div style={{ marginTop: 12, textAlign: 'right' }}>
          <Button type="primary" loading={checking} disabled={serviceUrl.trim() === ''} onClick={() => void runCheck()}>
            试匹配
          </Button>
        </div>
        {checkResult ? (
          <div style={{ marginTop: 18 }}>
            <Alert
              type={checkResult.matched ? 'success' : 'warning'}
              showIcon
              title={checkResult.matched ? '命中，会正常发票' : '未命中，客户端会收到 UNAUTHORIZED_SERVICE'}
            />
            <div style={{ marginTop: 12 }}>
              <KeyValue
                columns={1}
                items={[
                  { label: '提交的 service', value: <span className="nx-mono">{checkResult.serviceUrl}</span> },
                  { label: '命中的服务', value: checkResult.serviceName },
                  { label: '命中的服务 ID', value: checkResult.serviceId },
                  {
                    label: '命中的正则',
                    value: checkResult.matchedPattern ? <span className="nx-mono">{checkResult.matchedPattern}</span> : undefined,
                  },
                  { label: '该服务的协议版本', value: checkResult.protocolVersion },
                  { label: '参与匹配的候选服务数', value: checkResult.candidateCount },
                  { label: '未命中原因', value: checkResult.reason },
                ]}
              />
            </div>
            {checkResult.serviceId != null && checkResult.serviceId !== checkTarget?.row.id ? (
              <Alert
                style={{ marginTop: 12 }}
                type="warning"
                showIcon
                title="命中的不是当前这条服务"
                description=""
              />
            ) : null}
          </div>
        ) : null}
      </Modal>

      <Modal
        title="CAS 协议端点"
        open={endpointsOpen}
        onCancel={() => setEndpointsOpen(false)}
        footer={<Button onClick={() => setEndpointsOpen(false)}>关闭</Button>}
        width={680}
        destroyOnHidden
      >
        <Hint>以下是本平台对外暴露的 CAS 端点，客户端配置里把 casServerUrlPrefix 指向本站域名即可。</Hint>
        <div style={{ marginTop: 12 }}>
          <KeyValue columns={1} items={CAS_ENDPOINTS.map((item) => ({ ...item, value: <span className="nx-mono">{item.value}</span> }))} />
        </div>
        <Space orientation="vertical" style={{ width: '100%', marginTop: 16 }}>
          <Alert
            type="warning"
            showIcon
            title="租户解析"
            description="CAS 端点从请求头或域名解析租户，解析不到时落到平台租户。服务必须注册在实际使用的那个租户下，否则会一律返回 UNAUTHORIZED_SERVICE。"
          />
        </Space>
      </Modal>
    </>
  );
}
