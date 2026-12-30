import { useState } from 'react';
import { Alert, Button, Drawer, Form, Input, Modal, Tag, type TableColumnsType } from 'antd';
import { get, post } from '@/api/client';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { DataTable } from '@/components/DataTable';
import { Hint, KeyValue, StatusTag, Toolbar } from '@/components/ui';
import { toastError, toastSuccess } from '@/store/feedback';
import { formatTime } from '@/utils/format';

/** GET /api/v1/custom-domains 的单行，来自 CustomDomainService.toVo（私钥与证书 PEM 均不在其中） */
interface DomainRow {
  id: number;
  tenantId?: number;
  domain?: string;
  purpose?: string;
  sslMode?: string;
  cnameTarget?: string;
  verifyToken?: string;
  verified?: boolean;
  verifiedAt?: string;
  isPrimary?: number;
  certNotBefore?: string;
  certNotAfter?: string;
  hasCertificate?: boolean;
  status?: string;
  certState?: string;
  createdAt?: string;
}

/** GET /{id}/verify-info */
interface VerifyInfo {
  domain?: string;
  cnameTarget?: string;
  txtRecordName?: string;
  txtRecordValue?: string;
  verified?: boolean;
}

/** POST /{id}/verify */
interface VerifyResult {
  domain?: string;
  passed?: boolean;
  message?: string;
}

/** POST /{id}/certificate */
interface CertResult {
  notBefore?: string;
  notAfter?: string;
  subject?: string;
}

/** POST /{id}/certificate/reveal —— 私钥明文只在这一次响应里出现 */
interface CertBundle {
  domain?: string;
  certificatePem?: string;
  privateKeyPem?: string;
  notBefore?: string;
  notAfter?: string;
  certState?: string;
}

interface DnsRecordRow {
  type: string;
  host: string;
  value: string;
}

const PURPOSE_TEXT: Record<string, string> = {
  LOGIN: '登录门户',
  API: 'API 端点',
  CONSOLE: '管理控制台',
};

/** nxi_custom_domain.status：PENDING/ACTIVE/EXPIRED/DISABLED */
const STATUS_MAP: Record<string, { text: string; color?: string }> = {
  PENDING: { text: '待校验', color: 'warning' },
  ACTIVE: { text: '已生效', color: 'success' },
  EXPIRED: { text: '证书已过期', color: 'error' },
  DISABLED: { text: '已停用', color: 'default' },
};

/** CustomDomainService.certState：NONE/VALID/EXPIRING_SOON/EXPIRED */
const CERT_MAP: Record<string, { text: string; color?: string }> = {
  NONE: { text: '未上传', color: 'default' },
  VALID: { text: '有效', color: 'success' },
  EXPIRING_SOON: { text: '30 天内到期', color: 'warning' },
  EXPIRED: { text: '已过期', color: 'error' },
};

const PURPOSE_OPTIONS = [
  { label: '登录门户', value: 'LOGIN' },
  { label: 'API 端点', value: 'API' },
  { label: '管理控制台', value: 'CONSOLE' },
];

// ACME 自动签发在后端只有枚举值没有实现，显示出来即是一个点击后无响应的选项
const SSL_MODE_OPTIONS = [
  { label: '手动上传证书', value: 'MANUAL' },
  { label: '暂不启用 HTTPS', value: 'NONE' },
];

const fields: CrudField[] = [
  {
    name: 'domain',
    label: '域名',
    required: true,
    readonlyOnEdit: true,
    span: 24,
    placeholder: 'login.example.com',
    tooltip: '需要是你能自行修改 DNS 解析的域名；保存后不可修改，只能删除重建',
  },
  { name: 'purpose', label: '用途', type: 'select', options: PURPOSE_OPTIONS, initialValue: 'LOGIN' },
  {
    name: 'sslMode',
    label: '证书模式',
    type: 'select',
    options: SSL_MODE_OPTIONS,
    initialValue: 'MANUAL',
    tooltip: '选择手动上传后，在列表的「证书」操作里提交 PEM 证书链与私钥',
  },
  {
    name: 'isPrimary',
    label: '设为主域名',
    type: 'switch',
    tooltip: '同一租户只保留一个主域名，勾选后其余域名自动取消主域名标记',
  },
];

async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text);
    toastSuccess('已复制到剪贴板');
  } catch {
    toastError('复制失败，请手动选中文本复制');
  }
}

/**
 * 自定义域名：CRUD + DNS 校验信息下发 + 触发校验 + 证书上传。
 *
 * 校验与证书都是"看结果才知道下一步做什么"的操作，所以结果一律用弹窗完整展示
 * （失败原因、证书主体与有效期），而不是只弹一句"成功"。
 */
export default function CustomDomainsPage() {
  const [dns, setDns] = useState<{ row: DomainRow; info: VerifyInfo } | null>(null);
  const [verifyResult, setVerifyResult] = useState<VerifyResult | null>(null);
  const [certTarget, setCertTarget] = useState<DomainRow | null>(null);
  const [certResult, setCertResult] = useState<CertResult | null>(null);
  const [certBundle, setCertBundle] = useState<CertBundle | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [savingCert, setSavingCert] = useState(false);
  const [certForm] = Form.useForm<{ certificatePem: string; privateKeyPem: string }>();

  const runVerify = async (record: DomainRow) => {
    setVerifying(true);
    try {
      setVerifyResult(await post<VerifyResult>(`/api/v1/custom-domains/${record.id}/verify`));
    } catch {
      // 拦截器已提示错误
    } finally {
      setVerifying(false);
    }
  };

  const submitCert = async () => {
    if (!certTarget) {
      return;
    }
    const values = await certForm.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setSavingCert(true);
    try {
      const result = await post<CertResult>(`/api/v1/custom-domains/${certTarget.id}/certificate`, {
        certificatePem: values.certificatePem.trim(),
        privateKeyPem: values.privateKeyPem.trim(),
      });
      setCertTarget(null);
      certForm.resetFields();
      setCertResult(result ?? {});
    } catch {
      // 证书解析失败的原因由拦截器弹出，保留表单内容让用户改完重试
    } finally {
      setSavingCert(false);
    }
  };

  const dnsRecords: DnsRecordRow[] = dns
    ? [
        { type: 'CNAME', host: dns.info.domain ?? dns.row.domain ?? '', value: dns.info.cnameTarget ?? '' },
        { type: 'TXT', host: dns.info.txtRecordName ?? '', value: dns.info.txtRecordValue ?? '' },
      ]
    : [];

  const dnsColumns: TableColumnsType<DnsRecordRow> = [
    { title: '记录类型', dataIndex: 'type', width: 100 },
    {
      title: '主机记录',
      dataIndex: 'host',
      width: 260,
      render: (value: unknown) => <span className="nx-mono">{String(value)}</span>,
    },
    {
      title: '记录值',
      dataIndex: 'value',
      render: (value: unknown) => <span className="nx-mono" style={{ wordBreak: 'break-all' }}>{String(value)}</span>,
    },
    { title: 'TTL（建议）', key: 'ttl', width: 110, render: () => <span className="nx-mono">600</span> },
    {
      title: '',
      key: 'copy',
      width: 70,
      render: (_: unknown, record: DnsRecordRow) => (
        <Button type="link" size="small" onClick={() => void copyText(`${record.host}\t${record.value}`)}>
          复制
        </Button>
      ),
    },
  ];

  const config: CrudConfig<DomainRow> = {
    title: '自定义域名',
    description:
      '把登录门户挂到企业自己的域名下。新增后请到 DNS 服务商添加下发的 CNAME 与 TXT 记录，回到列表点「校验」确认生效，再上传 TLS 证书。平台自身不终结 TLS：证书在这里加密留档并跟踪到期，实际生效需要用「取回证书」把 PEM 装到反向代理上。',
    api: '/api/v1/custom-domains',
    permission: { write: 'custom-domain:write', delete: 'custom-domain:delete' },
    columns: [
      { title: '域名', dataIndex: 'domain', width: 220, mono: true },
      {
        title: '用途',
        dataIndex: 'purpose',
        width: 110,
        render: (value: unknown) => PURPOSE_TEXT[String(value)] ?? String(value ?? '-'),
      },
      {
        title: '状态',
        dataIndex: 'status',
        width: 120,
        render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={STATUS_MAP} />,
      },
      {
        title: 'DNS 校验',
        dataIndex: 'verified',
        width: 100,
        render: (value: unknown) =>
          value === true ? <StatusTag value="VERIFIED" /> : <Hint>未校验</Hint>,
      },
      {
        title: '主域名',
        dataIndex: 'isPrimary',
        width: 90,
        render: (value: unknown) => (value === 1 ? <Tag style={{ marginInlineEnd: 0 }}>主域名</Tag> : <span className="nx-faint">-</span>),
      },
      {
        title: '证书',
        dataIndex: 'certState',
        width: 130,
        render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={CERT_MAP} />,
      },
      { title: '证书到期', dataIndex: 'certNotAfter', width: 170, time: true },
      { title: '创建时间', dataIndex: 'createdAt', width: 170, time: true },
    ],
    fields,
    // 后端 isPrimary 是 0/1，CrudPage 的 switch 提交 boolean，这里显式转回整数
    transform: (values) => ({ ...values, isPrimary: values.isPrimary === true ? 1 : 0 }),
    actions: [
      {
        key: 'dns',
        label: 'DNS 记录',
        permission: 'custom-domain:read',
        run: async (record) => {
          const info = await get<VerifyInfo>(`/api/v1/custom-domains/${record.id}/verify-info`);
          setDns({ row: record, info: info ?? {} });
        },
      },
      {
        key: 'verify',
        label: '校验',
        permission: 'custom-domain:write',
        danger: false,
        confirm: {
          title: '立即查询 DNS 校验该域名？',
          description: '校验通过后域名才会用于按 Host 解析租户品牌；DNS 生效可能有 TTL 延迟。',
        },
        run: (record) => runVerify(record),
      },
      {
        key: 'cert',
        label: '证书',
        permission: 'custom-domain:write',
        run: (record) => {
          setCertTarget(record);
        },
      },
      {
        key: 'cert-reveal',
        label: '取回证书',
        permission: 'custom-domain:write',
        visible: (record) => record.hasCertificate === true,
        confirm: {
          title: '取回证书与私钥明文？',
          description: '私钥将以明文显示在弹窗里，本次取回会写入一条警告级审计。仅在需要把证书装到反向代理上时使用。',
        },
        run: async (record) => {
          setCertBundle(await post<CertBundle>(`/api/v1/custom-domains/${record.id}/certificate/reveal`) ?? {});
        },
      },
    ],
    detailExtra: (record) => [
      { label: '域名 ID', value: record.id },
      { label: 'CNAME 目标', value: <span className="nx-mono">{record.cnameTarget}</span> },
      { label: 'TXT 校验记录名', value: <span className="nx-mono">{`_nexusiam-verify.${record.domain ?? ''}`}</span> },
      { label: 'TXT 校验值', value: <span className="nx-mono">{record.verifyToken}</span> },
      { label: '已上传证书', value: record.hasCertificate ? '是' : '否' },
      { label: '证书生效时间', value: record.certNotBefore ? formatTime(record.certNotBefore) : undefined },
      { label: '校验通过时间', value: record.verifiedAt ? formatTime(record.verifiedAt) : undefined },
      {
        label: '私钥',
        value: <Hint>加密存储，列表与详情不回显；需要装到反代上用「取回证书」</Hint>,
      },
    ],
  };

  return (
    <>
      <CrudPage<DomainRow> {...config} />

      <Drawer
        title={`DNS 解析记录 · ${dns?.info.domain ?? dns?.row.domain ?? ''}`}
        size={820}
        open={dns !== null}
        onClose={() => setDns(null)}
        destroyOnHidden
      >
        {dns ? (
          <>
            <Alert
              type="info"
              showIcon
              style={{ marginBottom: 14 }}
              title="请到你的 DNS 服务商添加以下两条记录"
              description="CNAME 把访问指向平台入口，TXT 用于证明域名所有权。两条记录都生效后回到本页点击「立即校验」。TTL 建议 600 秒，改小可以让生效更快。"
            />
            <DataTable<DnsRecordRow>
              rowKey="type"
              size="small"
              source={{ records: dnsRecords, loading: false, pagination: false }}
              columns={dnsColumns}
            />
            <div style={{ marginTop: 16 }}>
              <KeyValue
                columns={2}
                items={[
                  { label: '域名', value: <span className="nx-mono">{dns.info.domain}</span> },
                  {
                    label: '当前校验状态',
                    value: dns.info.verified ? <StatusTag value="VERIFIED" /> : <StatusTag value="PENDING" map={STATUS_MAP} />,
                  },
                  { label: 'CNAME 目标', value: <span className="nx-mono">{dns.info.cnameTarget}</span> },
                  { label: 'TXT 记录名', value: <span className="nx-mono">{dns.info.txtRecordName}</span> },
                  {
                    label: 'TXT 记录值',
                    value: (
                      <span className="nx-mono" style={{ wordBreak: 'break-all' }}>
                        {dns.info.txtRecordValue}
                      </span>
                    ),
                  },
                  { label: '校验通过时间', value: dns.row.verifiedAt ? formatTime(dns.row.verifiedAt) : undefined },
                ]}
              />
            </div>
            <Toolbar style={{ marginTop: 18, marginBottom: 0 }}>
              <Button type="primary" loading={verifying} onClick={() => void runVerify(dns.row)}>
                立即校验
              </Button>
              <Button onClick={() => void copyText(dns.info.txtRecordValue ?? '')}>复制 TXT 记录值</Button>
              <div style={{ flex: 1 }} />
              <Hint>校验通过后状态会从「待校验」变为「已生效」</Hint>
            </Toolbar>
          </>
        ) : null}
      </Drawer>

      <Modal
        title="DNS 校验结果"
        open={verifyResult !== null}
        onCancel={() => setVerifyResult(null)}
        footer={<Button onClick={() => setVerifyResult(null)}>知道了</Button>}
        destroyOnHidden
      >
        {verifyResult ? (
          verifyResult.passed ? (
            <Alert
              type="success"
              showIcon
              title={`校验通过：${verifyResult.domain ?? ''}`}
              description="该域名已可用于按 Host 解析租户品牌。若要让终端用户通过 HTTPS 访问，还需要在列表的「证书」操作里上传 TLS 证书。"
            />
          ) : (
            <Alert
              type="error"
              showIcon
              title={`校验未通过：${verifyResult.domain ?? ''}`}
              description={
                verifyResult.message
                || '未检测到 TXT 记录或记录值不匹配，请确认已在 DNS 服务商处添加并且已经生效。'
              }
            />
          )
        ) : null}
      </Modal>

      <Modal
        title={`上传 TLS 证书 · ${certTarget?.domain ?? ''}`}
        open={certTarget !== null}
        onCancel={() => {
          setCertTarget(null);
          certForm.resetFields();
        }}
        onOk={() => void submitCert()}
        okText="提交"
        cancelText="取消"
        confirmLoading={savingCert}
        width={720}
        destroyOnHidden
        mask={{ closable: false }}
      >
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 14 }}
          title="私钥是敏感内容"
          description="私钥只在提交时经 HTTPS 传给后端，由 DataCryptoService 加密后写入 private_key_cipher；列表、详情与所有查询接口都不会回显它。需要装到反向代理上时，用列表的「取回证书」单独取回，那一步会留下警告级审计。"
        />
        {/* 私钥 PEM 明文不能留在 store 里，清空靠上面提交成功与 onCancel 两条关闭路径各自的
            resetFields。不挂 clearOnDestroy：它挂在卸载上，而 StrictMode 的模拟卸载会把
            刚回填的证书内容一起清掉（见 useEditorForm 说明）。 */}
        <Form form={certForm} layout="vertical">
          <Form.Item
            name="certificatePem"
            label="证书链（PEM）"
            rules={[{ required: true, message: '请粘贴 PEM 证书链' }]}
            tooltip="从服务器证书开始，中间证书按顺序附在后面"
          >
            <Input.TextArea
              rows={7}
              className="nx-mono"
              placeholder={'-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'}
            />
          </Form.Item>
          <Form.Item
            name="privateKeyPem"
            label="私钥（PEM，PKCS#8 或 PKCS#1）"
            rules={[{ required: true, message: '请粘贴与证书匹配的私钥' }]}
          >
            <Input.TextArea
              rows={6}
              className="nx-mono"
              placeholder={'-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----'}
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="证书已保存"
        open={certResult !== null}
        onCancel={() => setCertResult(null)}
        footer={<Button type="primary" onClick={() => setCertResult(null)}>知道了</Button>}
        destroyOnHidden
      >
        {certResult ? (
          <KeyValue
            columns={1}
            items={[
              { label: '证书主体', value: <span className="nx-mono">{certResult.subject}</span> },
              { label: '生效时间', value: certResult.notBefore ? formatTime(certResult.notBefore) : undefined },
              { label: '到期时间', value: certResult.notAfter ? formatTime(certResult.notAfter) : undefined },
              { label: '私钥', value: <Hint>已加密存储，需要时用「取回证书」</Hint> },
            ]}
          />
        ) : null}
      </Modal>

      <Modal
        title={`证书与私钥 · ${certBundle?.domain ?? ''}`}
        open={certBundle !== null}
        onCancel={() => setCertBundle(null)}
        footer={<Button type="primary" onClick={() => setCertBundle(null)}>关闭</Button>}
        width={760}
        destroyOnHidden
        mask={{ closable: false }}
      >
        {certBundle ? (
          <>
            <Alert
              type="warning"
              showIcon
              style={{ marginBottom: 14 }}
              title="平台自身不终结 TLS，证书要装到反向代理上才生效"
              description="把下面两段 PEM 分别存成 fullchain.pem 与 privkey.pem，配到 nginx 对应 server 块的 ssl_certificate / ssl_certificate_key，再 nginx -s reload。上传到本平台只做加密留档与到期提醒，不会自动装载。"
            />
            <KeyValue
              columns={1}
              items={[
                { label: '证书状态', value: <StatusTag value={certBundle.certState ?? null} map={CERT_MAP} /> },
                { label: '生效时间', value: certBundle.notBefore ? formatTime(certBundle.notBefore) : undefined },
                { label: '到期时间', value: certBundle.notAfter ? formatTime(certBundle.notAfter) : undefined },
              ]}
            />
            <Toolbar style={{ marginTop: 14 }}>
              <Hint>证书链（fullchain.pem）</Hint>
              <span className="nx-toolbar-spacer" />
              <Button size="small" onClick={() => void copyText(certBundle.certificatePem ?? '')}>复制</Button>
            </Toolbar>
            <Input.TextArea
              readOnly
              rows={8}
              className="nx-mono"
              value={certBundle.certificatePem ?? ''}
              style={{ marginBottom: 14 }}
            />
            <Toolbar>
              <Hint>私钥（privkey.pem）</Hint>
              <span className="nx-toolbar-spacer" />
              <Button size="small" danger onClick={() => void copyText(certBundle.privateKeyPem ?? '')}>复制私钥</Button>
            </Toolbar>
            <Input.TextArea readOnly rows={6} className="nx-mono" value={certBundle.privateKeyPem ?? ''} />
          </>
        ) : null}
      </Modal>
    </>
  );
}
