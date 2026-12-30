import { useState } from 'react';
import { Alert, Button, Input, Modal, Switch } from 'antd';
import { post } from '@/api/client';
import { IamFieldUsage } from '@/api/meta';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { SigningKeySelect } from '@/components/EntitySelects';
import { AttributeMapEditor } from '@/components/FieldMappingEditor';
import { Hint, KeyValue, StatusTag } from '@/components/ui';
import { toastSuccess } from '@/store/feedback';

/** com.nexusiam.sso.saml.SamlSpVO；私钥永不出现，spCertificate 是 SP 的公钥证书 */
interface SamlSpRow {
  id: number;
  tenantId?: number;
  entityId?: string;
  name?: string;
  acsUrl?: string;
  acsBinding?: string;
  sloUrl?: string | null;
  sloBinding?: string | null;
  nameIdFormat?: string;
  signAssertion?: boolean;
  signResponse?: boolean;
  encryptAssertion?: boolean;
  wantAuthnRequestsSigned?: boolean;
  forceAuthn?: boolean;
  attributeMapping?: Record<string, unknown> | null;
  defaultRelayState?: string | null;
  signingKeyId?: number | null;
  signingKeyKid?: string | null;
  status?: string;
  spCertificate?: string | null;
  /** 登记了才单独存；为空表示加密断言沿用 spCertificate */
  encryptionCertificate?: string | null;
  spMetadataPresent?: boolean;
  /** 只有详情接口 GET /{id} 才带元数据原文，列表为减轻载荷置 null */
  spMetadata?: string | null;
  idpEntityId?: string;
  idpMetadataUrl?: string;
  idpSsoRedirectUrl?: string;
  idpSsoPostUrl?: string;
  idpSloUrl?: string;
  createdAt?: string;
  updatedAt?: string;
}

/** POST /{id}/parse-metadata 的返回，com.nexusiam.sso.saml.SamlSpMetadataVO */
interface ParsedMetadata {
  applied?: boolean;
  entityId?: string;
  acsUrl?: string;
  acsBinding?: string;
  sloUrl?: string | null;
  sloBinding?: string | null;
  nameIdFormat?: string;
  nameIdFormats?: string[];
  certificatePem?: string | null;
  encryptionCertificatePem?: string | null;
  wantAuthnRequestsSigned?: boolean | null;
  sp?: SamlSpRow;
}

const BINDING_OPTIONS = [{ label: 'HTTP-POST', value: 'POST' }];

const SLO_BINDING_OPTIONS = [
  { label: 'HTTP-POST', value: 'POST' },
  { label: 'HTTP-Redirect', value: 'REDIRECT' },
];

/** SamlConstants.NAMEID_FORMATS，值是完整 URN，界面上只展示末段 */
const NAMEID_OPTIONS = [
  { label: 'unspecified（不限定）', value: 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified' },
  { label: 'emailAddress（邮箱）', value: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress' },
  { label: 'persistent（持久化名）', value: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent' },
  { label: 'transient（一次性名）', value: 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient' },
];

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
];

const SP_STATUS_MAP = {
  ACTIVE: { text: '启用', color: 'success' },
  DISABLED: { text: '停用' },
};

function shortNameId(value: unknown): string {
  const raw = String(value ?? '');
  if (raw === '') {
    return '-';
  }
  return raw.includes(':') ? raw.slice(raw.lastIndexOf(':') + 1) : raw;
}

function onOff(value: unknown, on = '是', off = '否'): string {
  return value === true ? on : off;
}

const fields: CrudField[] = [
  {
    name: 'name',
    label: 'SP 名称',
    required: true,
    placeholder: '如：Confluence',
  },
  {
    name: 'entityId',
    label: 'entityID',
    required: true,
    span: 24,
    tooltip: '必须与 SP 发出的 AuthnRequest 里的 Issuer 完全一致，差一个字符就会校验失败',
    placeholder: 'https://confluence.example.com/saml/metadata',
  },
  {
    name: 'acsUrl',
    label: 'ACS 地址',
    required: true,
    span: 24,
    tooltip: 'AssertionConsumerService，断言只投递到这个地址',
    placeholder: 'https://confluence.example.com/saml/acs',
  },
  {
    name: 'acsBinding',
    label: 'ACS 绑定',
    type: 'select',
    options: BINDING_OPTIONS,
    initialValue: 'POST',
    tooltip: '当前版本只实现 HTTP-POST；HTTP-Artifact 需要 SOAP 端点与 artifact 存储，服务端会直接拒绝',
  },
  {
    name: 'sloUrl',
    label: 'SLO 地址',
    span: 24,
    tooltip: 'SingleLogoutService，留空表示该 SP 不支持单点登出',
    placeholder: 'https://confluence.example.com/saml/slo',
  },
  { name: 'sloBinding', label: 'SLO 绑定', type: 'select', options: SLO_BINDING_OPTIONS, initialValue: 'POST' },
  { name: 'nameIdFormat', label: 'NameID 格式', type: 'select', options: NAMEID_OPTIONS },
  { name: 'signAssertion', label: '签名 Assertion', type: 'switch', initialValue: true },
  { name: 'signResponse', label: '签名 Response', type: 'switch', initialValue: false },
  {
    name: 'encryptAssertion',
    label: '加密 Assertion',
    type: 'switch',
    initialValue: false,
    tooltip:
      '整段断言用 SP 的公钥加密（AES-256-CBC 内容 + RSA-OAEP 密钥传输），密文中只保留一次性对称密钥。'
      + '顺序是先签名再加密，因此 SP 解密后仍能验签。必须提供 RSA 证书（SP 证书或单独的加密证书），'
      + '证书为 EC 时一律保存失败，在配置期即明确拒绝，而不是在登录时报「无法解密」',
  },
  {
    name: 'wantAuthnRequestsSigned',
    label: '强制校验请求签名',
    type: 'switch',
    initialValue: false,
    tooltip: '开启后 SP 必须用证书对 AuthnRequest 签名，因此必须同时提供 SP 证书',
  },
  { name: 'forceAuthn', label: '强制重新认证', type: 'switch', initialValue: false },
  {
    name: 'signingKeyId',
    label: '签名密钥',
    tooltip:
      '只列出已激活的密钥，选项上是 kid · 算法 · 状态。留空则使用本租户 ACTIVE 的 RS256 SIGNING 密钥；'
      + '算法是否支持 XML-DSig 由后端判定，选了不支持的会被指名拒绝',
    component: <SigningKeySelect placeholder="留空 = 用本租户默认的生效签名密钥" />,
  },
  { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, initialValue: 'ACTIVE' },
  {
    name: 'defaultRelayState',
    label: '默认 RelayState',
    span: 24,
    tooltip: 'SP 未带 RelayState 时登录后回跳的地址',
  },
  {
    name: 'attributeMapping',
    label: '属性映射',
    type: 'json',
    jsonShape: 'object',
    span: 24,
    tooltip:
      '每一行是「IAM 字段 → SP 要求的 SAML Attribute 名」。IAM 字段从下拉框里选，下拉框与保存期校验读的是同一份词表，词表外的名字保存时就会被拒',
    component: (
      <AttributeMapEditor
        usage={IamFieldUsage.samlAttribute}
        iamSide="key"
        keyLabel="IAM 字段（取值来源）"
        valueLabel="SAML Attribute 名（发给 SP）"
        valuePlaceholder="如 uid、mail，或 urn:oid:0.9.2342.19200300.100.1.1"
        hint={
          <>
            <div>
              默认属性集（username / email / displayName / phone / orgName / roles，
              属性名与字段名相同）
            </div>
            <div>
              租户扩展属性的字段名必须携带 attr. 前缀
            </div>
          </>
        }
      />
    ),
  },
  {
    name: 'spCertificate',
    label: 'SP 证书（PEM）',
    type: 'textarea',
    span: 24,
    tooltip:
      'SP 的 X.509 公钥证书，用来验证 SP 发来的签名请求；开启「强制校验请求签名」时必填。'
      + '开启「加密 Assertion」且没有单独登记加密证书时，也用它来加密断言',
    placeholder: '-----BEGIN CERTIFICATE-----',
  },
  {
    name: 'encryptionCertificate',
    label: 'SP 加密证书（PEM）',
    type: 'textarea',
    span: 24,
    tooltip:
      '仅在 SP 的签名证书与加密证书是两张时填写（部分 IdP 会分开签发）。'
      + '填错会导致登录时 SP 报 unable to decrypt，而平台审计仍显示签发成功。'
      + '与 SP 证书同一张时留空，沿用上面那张',
    placeholder: '-----BEGIN CERTIFICATE-----（与 SP 证书同一张时不用填）',
  },
  {
    name: 'spMetadata',
    label: 'SP 元数据原文',
    type: 'textarea',
    span: 24,
    tooltip: '仅留档，不会自动解析。要按元数据回填 entityID / ACS / 证书，请保存后用列表里的「导入元数据」',
  },
];

/**
 * SAML 2.0 SP 注册表。
 *
 * <p>IdP 侧的 entityID、元数据地址、SSO 与 SLO 端点由服务端按租户拼好放在详情里，
 * 管理员直接复制进 SP 即可 —— 这些值填错是 SAML 对接失败最常见的原因，
 * 所以不在前端拼字符串，一律取后端计算出的值。</p>
 */
export default function SamlSpsPage() {
  const [metaTarget, setMetaTarget] = useState<{ row: SamlSpRow; done: () => void } | null>(null);
  const [xml, setXml] = useState('');
  const [previewOnly, setPreviewOnly] = useState(false);
  const [parsed, setParsed] = useState<ParsedMetadata | null>(null);
  const [parsing, setParsing] = useState(false);

  const closeMetadata = () => {
    const done = metaTarget?.done;
    setMetaTarget(null);
    setXml('');
    setParsed(null);
    setPreviewOnly(false);
    done?.();
  };

  const runParse = async () => {
    if (!metaTarget) {
      return;
    }
    if (xml.trim() === '') {
      setParsed(null);
      return;
    }
    setParsing(true);
    try {
      const result = await post<ParsedMetadata>(`/api/v1/saml-sps/${metaTarget.row.id}/parse-metadata`, {
        xml,
        apply: !previewOnly,
      });
      setParsed(result);
      if (!previewOnly) {
        toastSuccess('元数据已回填');
      }
    } catch {
      // 拦截器已提示；弹窗保留，改完 XML 可以直接重试
    } finally {
      setParsing(false);
    }
  };

  const config: CrudConfig<SamlSpRow> = {
    title: 'SAML SP',
    description:
      'SAML 2.0 服务方注册表。断言的收件地址、签名方式、NameID 格式与属性映射都在这里配置；IdP 侧端点在详情里给出，直接复制到 SP 即可。',
    api: '/api/v1/saml-sps',
    permission: { write: 'sso:write', delete: 'sso:delete' },
    columns: [
      { title: 'SP 名称', dataIndex: 'name', width: 160 },
      {
        title: 'entityID',
        dataIndex: 'entityId',
        width: 300,
        render: (value) => <span className="nx-mono">{String(value ?? '-')}</span>,
      },
      {
        title: 'ACS',
        dataIndex: 'acsUrl',
        width: 280,
        render: (value, record) => (
          <div>
            <div className="nx-mono" style={{ wordBreak: 'break-all' }}>
              {String(value ?? '-')}
            </div>
            <Hint>{record.acsBinding ?? 'POST'}</Hint>
          </div>
        ),
      },
      { title: 'NameID', dataIndex: 'nameIdFormat', width: 130, render: shortNameId },
      {
        title: '签名',
        dataIndex: 'signAssertion',
        width: 130,
        render: (value, record) =>
          [record.signResponse === true ? 'Response' : null, value === true ? 'Assertion' : null]
            .filter((part) => part !== null)
            .join(' + ') || '不签名',
      },
      { title: '签名密钥', dataIndex: 'signingKeyKid', width: 200, mono: true },
      {
        title: '状态',
        dataIndex: 'status',
        width: 90,
        render: (value) => <StatusTag value={value == null ? null : String(value)} map={SP_STATUS_MAP} />,
      },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [
      { name: 'entityId', label: 'entityID', width: 240 },
      { name: 'nameIdFormat', label: 'NameID 格式', type: 'select', options: NAMEID_OPTIONS, width: 220 },
      { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 120 },
    ],
    fields,
    actions: [
      {
        key: 'parse-metadata',
        label: '导入元数据',
        permission: 'sso:write',
        // 返回一个到弹窗关闭才 resolve 的 Promise：CrudPage 会 await 它再刷新表格，
        // 这样回填成功后列表一定是新值，不需要另找刷新入口
        run: (record) =>
          new Promise<void>((resolve) => {
            setMetaTarget({ row: record, done: resolve });
          }),
      },
    ],
    detailExtra: (record) => [
      { label: 'SP ID', value: record.id },
      { label: '租户 ID', value: record.tenantId },
      { label: 'SLO 地址', value: record.sloUrl },
      { label: 'SLO 绑定', value: record.sloBinding },
      { label: '强制校验请求签名', value: onOff(record.wantAuthnRequestsSigned) },
      { label: '强制重新认证', value: onOff(record.forceAuthn) },
      { label: '断言加密', value: onOff(record.encryptAssertion, '已开启', '未开启') },
      {
        label: '加密所用证书',
        value: record.encryptAssertion
          ? record.encryptionCertificate
            ? '单独的加密证书'
            : '沿用 SP 证书'
          : undefined,
      },
      { label: '默认 RelayState', value: record.defaultRelayState },
      { label: '已留档元数据', value: onOff(record.spMetadataPresent, '是', '否') },
      { label: '创建时间', value: record.createdAt },
      { label: 'IdP entityID', value: <span className="nx-mono">{record.idpEntityId}</span> },
      { label: 'IdP 元数据地址', value: <span className="nx-mono">{record.idpMetadataUrl}</span> },
      { label: 'IdP SSO（Redirect）', value: <span className="nx-mono">{record.idpSsoRedirectUrl}</span> },
      { label: 'IdP SSO（POST）', value: <span className="nx-mono">{record.idpSsoPostUrl}</span> },
      { label: 'IdP SLO', value: <span className="nx-mono">{record.idpSloUrl}</span> },
    ],
  };

  return (
    <>
      <CrudPage<SamlSpRow> {...config} />
      <Modal
        title={`导入 SP 元数据 · ${metaTarget?.row.name ?? ''}`}
        open={metaTarget !== null}
        onCancel={closeMetadata}
        width={820}
        destroyOnHidden
        mask={{ closable: false }}
        footer={null}
      >
        <Alert
          type="info"
          showIcon
          title="粘贴 SP 自身签发的元数据 XML"
          description="entityID、ACS、SLO、NameID 格式与 SP 证书均从元数据读取，比手工填写可靠。开启「仅预览」可先查看解析结果再决定是否落库。"
          style={{ marginBottom: 14 }}
        />
        <Input.TextArea
          rows={10}
          className="nx-mono"
          value={xml}
          onChange={(event) => setXml(event.target.value)}
          placeholder='<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="…">'
        />
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginTop: 12 }}>
          <Switch checked={previewOnly} onChange={setPreviewOnly} />
          <span>仅预览，不写入配置</span>
          <div style={{ flex: 1 }} />
          <Button type="primary" loading={parsing} disabled={xml.trim() === ''} onClick={() => void runParse()}>
            解析
          </Button>
        </div>
        {parsed ? (
          <div style={{ marginTop: 18 }}>
            <Hint>解析结果{parsed.applied ? '（已写入配置）' : '（仅预览）'}</Hint>
            <div style={{ marginTop: 8 }}>
              <KeyValue
                columns={1}
                items={[
                  { label: 'entityID', value: <span className="nx-mono">{parsed.entityId}</span> },
                  { label: 'ACS', value: <span className="nx-mono">{parsed.acsUrl}</span> },
                  { label: 'ACS 绑定', value: parsed.acsBinding },
                  { label: 'SLO', value: <span className="nx-mono">{parsed.sloUrl}</span> },
                  { label: 'SLO 绑定', value: parsed.sloBinding },
                  { label: 'NameID 格式', value: shortNameId(parsed.nameIdFormat) },
                  {
                    label: '元数据声明的全部 NameID 格式',
                    value: (parsed.nameIdFormats ?? []).map(shortNameId).join('、') || undefined,
                  },
                  {
                    label: '要求 AuthnRequest 签名',
                    value: parsed.wantAuthnRequestsSigned == null ? undefined : onOff(parsed.wantAuthnRequestsSigned),
                  },
                  { label: '解析到 SP 证书', value: onOff(!!parsed.certificatePem, '是', '否') },
                  {
                    label: '解析到单独的加密证书',
                    value: parsed.encryptionCertificatePem
                      ? '是（元数据里 use="encryption" 与签名证书不同）'
                      : '否（与签名证书同一张，或元数据未声明）',
                  },
                ]}
              />
            </div>
          </div>
        ) : null}
      </Modal>
    </>
  );
}
