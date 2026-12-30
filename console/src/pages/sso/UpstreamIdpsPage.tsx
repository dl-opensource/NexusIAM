import { useCallback, useEffect, useMemo, useState } from 'react';
import { Alert, Button, Form, Input, Modal, Select, Space, Typography } from 'antd';
import { patch, reasonOf } from '@/api/client';
import { IamFieldUsage } from '@/api/meta';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { RoleIdOrCodeTags, IdSourceSelect } from '@/components/EntitySelects';
import { AttributeMapEditor } from '@/components/FieldMappingEditor';
import { OrgTreeSelect } from '@/components/OrgTreeSelect';
import { Hint, JsonBlock, KeyValue, StatusTag } from '@/components/ui';
import { toastSuccess } from '@/store/feedback';
import { formatTime } from '@/utils/format';
import {
  upstreamApi,
  type ProviderCatalog,
  type UpstreamIdp,
  type UpstreamTestResult,
} from '@/api/upstream';

/** 与后端 UpstreamIdpSaveRequest 的 @Pattern 一致，改这里必须同时改后端。 */
const POLICY_OPTIONS = [
  { label: '首次登录手动认领（FIRST_LOGIN_MANUAL）', value: 'FIRST_LOGIN_MANUAL' },
  { label: '按已验证邮箱自动关联（AUTO_BY_EMAIL）', value: 'AUTO_BY_EMAIL' },
  { label: '只允许管理员预先关联（ADMIN_ONLY）', value: 'ADMIN_ONLY' },
  { label: '禁止登录（FORBIDDEN）', value: 'FORBIDDEN' },
];

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'INACTIVE' },
];

const SHOW_ON_LOGIN_OPTIONS = [
  { label: '显示', value: 1 },
  { label: '不显示', value: 0 },
];

/**
 * 组织落地模式。与后端 {@code UpstreamIdpService.LANDING_MODES} 同一份词表，改这里必须同时改后端。
 *
 * <p>默认 OFF 是刻意选的：存量上游一行没动过，登录行为就必须与从前逐字一致。</p>
 */
const LANDING_OPTIONS = [
  { label: '不落地（只用上面的落地组织）', value: 'OFF' },
  { label: '仅首次建号时挂到所属部门', value: 'FIRST_ONLY' },
  { label: '每次登录都对齐所属部门', value: 'FOLLOW' },
  { label: '只把主组织改到所属部门', value: 'PRIMARY_ONLY' },
];

const LANDING_TEXT: Record<string, string> = {
  OFF: '不落地',
  FIRST_ONLY: '仅首次建号',
  FOLLOW: '每次登录对齐',
  PRIMARY_ONLY: '只改主组织',
};

/**
 * 关联策略的中文解释。列表里只显示编码会逼着管理员去猜哪个更严，
 * 而这里的选择直接决定「一个上游身份能不能自己走进来」。
 */
const POLICY_TEXT: Record<string, string> = {
  FIRST_LOGIN_MANUAL: '首次登录手动认领',
  AUTO_BY_EMAIL: '按已验证邮箱自动关联',
  ADMIN_ONLY: '仅管理员预关联',
  FORBIDDEN: '禁止登录',
};

const GROUP_TEXT: Record<string, string> = {
  STANDARD: '标准协议',
  ENTERPRISE: '企业身份源',
  SOCIAL: '社会化登录',
};

/** config 里凭据键的掩码值，与后端 SourceConfigSecrets.MASK 一致。 */
const MASK = '******';

function textOf(value: unknown, fallback = '-'): string {
  return value == null || value === '' ? fallback : String(value);
}

/**
 * 按类型契约拼一份可填的 config 骨架。
 *
 * 凭据键留空而不是写占位符：新建时后端没有旧密文可还原，掩码会被 mergeSecrets
 * 直接丢掉，随后必填校验报的错会指向一个用户明明"填了"的字段。
 */
function exampleOf(catalog?: ProviderCatalog): string {
  if (!catalog) {
    return '{}';
  }
  const skeleton: Record<string, unknown> = {};
  (catalog.fields ?? []).forEach((field) => {
    if (field.secret) {
      skeleton[field.name] = '';
      return;
    }
    if (field.defaultValue != null && field.defaultValue !== '') {
      skeleton[field.name] = field.defaultValue;
      return;
    }
    skeleton[field.name] = field.placeholder ? `<${field.placeholder}>` : '';
  });
  return JSON.stringify(skeleton, null, 2);
}

/**
 * config 输入框：除了 JSON 文本域，还在框下方显示当前所选类型的字段契约。
 *
 * 契约只能从 GET /catalogs 拿，而 CrudPage 的 tooltip 是构建表单时就固定的字符串，
 * 无法跟随类型下拉变化 —— 所以走 field.component，用 Form.useWatch 读当前类型。
 */
function ConfigField({
  catalogs,
  value,
  onChange,
}: {
  catalogs: ProviderCatalog[];
  value?: string;
  onChange?: (next: string) => void;
}) {
  const form = Form.useFormInstance();
  const selected = Form.useWatch('type', form);
  const catalog = catalogs.find((item) => item.type === String(selected ?? '').toUpperCase());
  const fields = catalog?.fields ?? [];
  const secrets = fields.filter((item) => item.secret).map((item) => item.name);
  const example = exampleOf(catalog);

  return (
    <div>
      <Input.TextArea
        rows={10}
        className="nx-mono"
        value={value}
        placeholder={example}
        onChange={(event) => onChange?.(event.target.value)}
      />
      <div style={{ marginTop: 6, display: 'flex', gap: 12, alignItems: 'flex-start' }}>
        <Hint style={{ flex: 1 }}>
          {catalog
            ? `必填：${fields.filter((item) => item.required).map((item) => item.label || item.name).join('、') || '无'}`
            : '先选择上游类型，这里会列出该类型需要的全部配置项'}
        </Hint>
        <Button size="small" disabled={!catalog} onClick={() => onChange?.(example)}>
          填入模板
        </Button>
      </div>
      {catalog ? (
        <div style={{ marginTop: 8 }}>
          {fields.map((field) => (
            <div key={field.name} style={{ marginBottom: 4 }}>
              <Hint>
                <span className="nx-mono">{field.name}</span>
                {field.required ? '（必填）' : ''}
                {field.secret ? '（凭据，加密落库）' : ''}
                {field.label ? ` — ${field.label}` : ''}
                {field.help ? `：${field.help}` : ''}
                {field.options && field.options.length > 0 ? `；可选值 ${field.options.join(' / ')}` : ''}
              </Hint>
            </div>
          ))}
        </div>
      ) : null}
      {secrets.length > 0 ? (
        <div style={{ marginTop: 6 }}>
          <Hint>
            凭据键（{secrets.join('、')}）加密落库，任何接口都只回显 {MASK}；
            编辑时保留 {MASK} 表示沿用原值，改成新的明文表示轮换。
          </Hint>
        </div>
      ) : null}
      {catalog?.supportsPkce ? <Hint>该类型支持 PKCE，公共客户端可以不配 clientSecret。</Hint> : null}
    </div>
  );
}

/**
 * 类型下拉：后端把「契约已登记」与「适配器已实现」分成两件事下发。
 *
 * available=false 的类型只是契约先行，选了它必然在保存校验或用户登录时失败，
 * 而失败点离选择点很远，所以当场置灰并把原因摊开——但仍然留在清单里，
 * 管理员需要知道平台规划了哪些类型、自己缺的那一种卡在哪。
 */
function TypeSelect({
  catalogs,
  value,
  onChange,
}: {
  catalogs: ProviderCatalog[];
  value?: string;
  onChange?: (next?: string) => void;
}) {
  const selected = catalogs.find((item) => item.type === value);
  const hasUnavailable = catalogs.some((item) => item.available === false);

  return (
    <div>
      <Select
        allowClear
        style={{ width: '100%' }}
        placeholder="选择上游类型"
        value={value}
        onChange={onChange}
        options={catalogs.map((item) => ({
          value: item.type,
          disabled: item.available === false,
          label:
            item.available === false
              ? `${item.label || item.type}（暂未实现）`
              : `${item.label || item.type}（${GROUP_TEXT[item.group ?? ''] ?? item.group ?? '其它'}）`,
          // 原生 tooltip：置灰的选项点不开，悬停是唯一还能读到原因的地方
          title: item.available === false ? item.unavailableReason || '适配器尚未实现，暂不可选' : undefined,
        }))}
      />
      {selected?.available === false ? (
        <div style={{ marginTop: 6 }}>
          <Hint>
            该类型不可用：{selected.unavailableReason || '后端只登记了契约，适配器尚未实现'}。
            已有记录会原样保留，但换到它上面会在保存或登录时被拒。
          </Hint>
        </div>
      ) : hasUnavailable ? (
        <div style={{ marginTop: 6 }}>
          <Hint>标灰的类型后端已登记契约、适配器尚未实现，暂时选不了。</Hint>
        </div>
      ) : null}
    </div>
  );
}

function TestResultModal({ result, onClose }: { result: UpstreamTestResult | null; onClose: () => void }) {
  return (
    <Modal
      title="上游连通性自检"
      open={result !== null}
      onCancel={onClose}
      footer={<Button onClick={onClose}>关闭</Button>}
      width={760}
      destroyOnHidden
    >
      {result ? (
        <>
          <KeyValue
            columns={2}
            items={[
              { label: '结果', value: <StatusTag value={result.success ? 'SUCCESS' : 'FAILED'} /> },
              { label: '总耗时', value: `${result.latencyMs ?? 0} ms` },
              { label: '探测端点', value: result.endpoint ? <span className="nx-mono">{result.endpoint}</span> : undefined },
              { label: '上游状态码', value: result.upstreamStatus ?? undefined },
              { label: '检查时间', value: result.checkedAt ? formatTime(result.checkedAt) : undefined },
              { label: '结论', value: result.message },
            ]}
          />
          {result.upstreamMessage ? (
            <div style={{ marginTop: 14 }}>
              <Hint>上游返回的原文（已剔除凭据）</Hint>
              <div style={{ marginTop: 6 }}>
                <pre
                  className="nx-mono"
                  style={{
                    margin: 0,
                    padding: 10,
                    maxHeight: 160,
                    overflow: 'auto',
                    background: 'var(--nx-fill)',
                    border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
                    fontSize: 12,
                    whiteSpace: 'pre-wrap',
                    wordBreak: 'break-all',
                  }}
                >
                  {result.upstreamMessage}
                </pre>
              </div>
            </div>
          ) : null}
          {result.steps && result.steps.length > 0 ? (
            <div style={{ marginTop: 14 }}>
              <Hint>分步结果</Hint>
              <div style={{ marginTop: 6 }}>
                {result.steps.map((step, index) => (
                  <div
                    key={`${step.name ?? 'step'}-${index}`}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 10,
                      padding: '8px 0',
                      borderBottom: 'var(--nx-line-width, 1px) solid var(--nx-line)',
                    }}
                  >
                    <StatusTag value={step.success ? 'SUCCESS' : 'FAILED'} />
                    <div style={{ flex: '1 1 auto', minWidth: 0 }}>
                      <div style={{ fontSize: 13 }}>{textOf(step.name, `第 ${index + 1} 步`)}</div>
                      {step.message ? <Hint>{step.message}</Hint> : null}
                      {step.endpoint ? <Hint>{step.endpoint}</Hint> : null}
                    </div>
                    <Hint>{step.latencyMs ?? 0} ms</Hint>
                  </div>
                ))}
              </div>
            </div>
          ) : null}
          {result.detail && Object.keys(result.detail).length > 0 ? (
            <div style={{ marginTop: 14 }}>
              <Hint>补充信息（发现文档里的 issuer、支持的 scope 等）</Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={result.detail} maxHeight={240} />
              </div>
            </div>
          ) : null}
        </>
      ) : null}
    </Modal>
  );
}

/**
 * 上游身份提供方：把企业已有的 IdP（钉钉 / 飞书 / 企业微信 / GitHub / 通用 OIDC…）
 * 接成登录方式。
 *
 * 类型下拉、字段契约、必填项、凭据键一律来自 GET /api/v1/upstream-idps/catalogs，
 * 后端新增适配器时界面自动跟上，页面里不维护第二份清单。
 *
 * 关联策略是本页唯一涉及账号安全的选项：AUTO_BY_EMAIL 仅在 emailVerified=true 时生效，
 * 上游未验证邮箱时将允许账号接管。默认取 FIRST_LOGIN_MANUAL，
 * 由用户以平台口令证明账号归属。
 */
export default function UpstreamIdpsPage() {
  const [catalogs, setCatalogs] = useState<ProviderCatalog[]>([]);
  /** 契约加载失败的原因；null 表示加载成功（或还没开始）。失败时必须说清，见下方 notice */
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<UpstreamTestResult | null>(null);
  const [catalogOpen, setCatalogOpen] = useState(false);

  const loadCatalogs = useCallback(() => {
    setCatalogError(null);
    upstreamApi
      .catalogs()
      .then((list) => setCatalogs(list ?? []))
      // 静默成空数组等于宣称「后端一个适配器都没有」，而真相可能是网络或权限出了问题；
      // catalogs 接口本身已置 silent（见 api/upstream.ts），失败原因由页面 notice 常驻展示
      .catch((error: unknown) => {
        setCatalogs([]);
        setCatalogError(reasonOf(error));
      });
  }, []);

  useEffect(() => {
    loadCatalogs();
  }, [loadCatalogs]);

  // 只给列表筛选用：筛选必须覆盖库里已有的记录，哪怕它的类型如今已不可选，
  // 否则那条记录再也筛不出来。表单里的类型下拉是 TypeSelect，未实现的类型置灰。
  const typeOptions = useMemo(
    () =>
      catalogs.map((item) => ({
        label: item.available
          ? `${item.label || item.type}（${GROUP_TEXT[item.group ?? ''] ?? item.group ?? '其它'}）`
          : `${item.label || item.type}（暂未实现）`,
        value: item.type,
      })),
    [catalogs],
  );

  const fields: CrudField[] = [
    {
      name: 'code',
      label: '上游编码',
      required: true,
      readonlyOnEdit: true,
      placeholder: '如 corp-wecom',
      tooltip:
        '租户内唯一。回调地址 /sso/upstream/{租户编码}/{code}/callback 里带着它，改编码等于让上游登记的回调地址全部失效，所以创建后不可修改',
    },
    { name: 'name', label: '名称', required: true, tooltip: '登录页按钮与错误提示里显示的名字' },
    {
      name: 'type',
      label: '类型',
      type: 'select',
      required: true,
      tooltip: '清单来自后端适配器契约；换类型会按目标类型的契约重新校验 config',
      // CrudFieldOption 只有 label/value，表达不了「这一项存在但选不了」，所以走自定义控件
      component: <TypeSelect catalogs={catalogs} />,
    },
    {
      name: 'accountLinkPolicy',
      label: '账号关联策略',
      type: 'select',
      required: true,
      options: POLICY_OPTIONS,
      initialValue: 'FIRST_LOGIN_MANUAL',
      tooltip:
        'FIRST_LOGIN_MANUAL：首次登录弹出认领页，用户用平台口令证明账号归属；AUTO_BY_EMAIL：上游返回 emailVerified=true 且邮箱在平台已存在时自动关联；ADMIN_ONLY：只有管理员预先关联过的账号能登录；FORBIDDEN：一律拒绝。留空按最严的 ADMIN_ONLY 处理',
    },
    {
      name: 'config',
      label: '协议参数',
      type: 'json',
      jsonShape: 'object',
      required: true,
      span: 24,
      tooltip: 'JSON 对象，键随类型变化；凭据键加密落库并只回显 ******',
      component: <ConfigField catalogs={catalogs} />,
    },
    {
      name: 'attributeMapping',
      label: '属性映射',
      type: 'json',
      jsonShape: 'object',
      span: 24,
      tooltip:
        '每一行是「平台字段 → 上游 claim 路径」，例如 email 行填 mail，表示用上游的 mail 写入平台的邮箱。平台字段从下拉框中选择，下拉框与保存期校验读取同一份词表',
      component: (
        <AttributeMapEditor
          usage={IamFieldUsage.upstreamTarget}
          iamSide="key"
          keyLabel="平台字段（写入 IAM）"
          valueLabel="上游 claim 路径"
          valuePlaceholder="如 mail、profile.phone_number"
          hint={
            <>
              <div>
                claim 路径支持点号取嵌套值，取不到值或值为空白时该行跳过，不会把平台字段清空。
                可映射的目标只有 username / email / mobile（phone 是同一个目标的另一种拼法）/
                displayName / avatar，其中 username 与 avatar 只在首次登录自动建号时写一次，
                之后上游怎么改都不会同步过来。
              </div>
              <div style={{ marginTop: 4 }}>
                下面三个目标刻意不可映射，保存时按各自的原因明确拒绝 —— 这与「名字拼错」是两回事，
                换个写法也绕不过去：
              </div>
              <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
                <li>externalId —— 它是上游身份与本地账号的关联主键，映射能改它就等于把这条上游身份指到另一个人身上</li>
                <li>unionId —— 与 externalId 一样是关联主键（同一上游跨应用的统一标识），改它等于换了一个人</li>
                <li>
                  emailVerified —— 它是「按邮箱自动关联」唯一的信任来源，映射能把它设成已验证，
                  一次配置失误就能把上游身份挂到别人的本地账号上（账号接管）
                </li>
              </ul>
            </>
          }
        />
      ),
    },
    {
      name: 'autoProvision',
      label: '自动建号',
      type: 'switch',
      initialValue: false,
      tooltip: 'AUTO_BY_EMAIL 策略下匹配不到账号时自动创建；创建的账号没有口令，唯一登录方式就是这条上游关联',
    },
    {
      name: 'trustedEmailDomains',
      label: '可信邮箱域名',
      span: 24,
      tooltip:
          '仅 AUTO_BY_EMAIL 策略下生效。默认只信任上游声明 emailVerified=true 的邮箱；登记域名后，即使上游未验证邮箱，后缀命中白名单也允许按邮箱自动关联，适用于企业自有域（员工无法自填该域邮箱）。以 . 开头（如 .company.com）表示连同子域一起信任。留空表示不额外信任任何未验证邮箱。社交类上游（QQ / 微博等）不要填，否则将允许账号接管',
      component: (
          <Select
              mode="tags"
              tokenSeparators={[',']}
              placeholder="如 company.com，回车或逗号分隔；.company.com 表示含子域"
          />
      ),
    },
    {
      name: 'targetOrgId',
      label: '落地组织',
      component: <OrgTreeSelect placeholder="选择组织，可留空" />,
      tooltip: '自动建号时挂在这个组织下；留空表示不指定主组织。下面开了「组织落地」时，它也是解不出部门时的回落目标',
    },
    {
      name: 'orgLandingMode',
      label: '组织落地',
      type: 'select',
      options: LANDING_OPTIONS,
      initialValue: 'OFF',
      tooltip:
        '上游登录后自动把人挂到他在上游所属的部门。四种取值：不落地（默认，只用上面的落地组织）；'
        + '仅首次建号（建号时写入，之后管理员在控制台修改过就不会被登录改回）；'
        + '每次对齐（只在本上游建立的归属里增删，不抢主组织）；'
        + '只改主组织（只在他本来就属于那个部门时改主指针，不新增归属）。'
        + '除「只改主组织」外，解不出部门时都回落到上面的落地组织并记一条 WARN 审计；'
        + '部门挂不上永远不会把人拒在门外。',
    },
    {
      name: 'orgSourceId',
      label: '部门标识来源',
      component: <IdSourceSelect placeholder="选择同步了组织的身份源" />,
      tooltip:
        '上游给的部门编号按哪个身份源的 external_id 反查本地组织 —— 这是唯一有权威来源的匹配（那些组织本来就是'
        + '该源同步进来的，external_id 就是它给的那个部门号）。源必须启用且数据分类里勾了组织，'
        + '否则保存会被直接拒绝。',
    },
    {
      name: 'orgClaimPath',
      label: '部门 claim 路径',
      placeholder: '如 department / user.department_id',
      tooltip:
        '上游返回体里部门标识的点路径（支持嵌套）。数组（["10","20"]）与逗号分隔串（"10,20"）都认，'
        + '一个人可以属多个部门；一次登录最多取 64 个标识。这里填的是部门标识所在的路径而不是部门名称：'
        + '本地只按 external_id 反查，不做名称匹配（同名部门太常见，猜错会把人挂进隔壁部门）。',
    },
    {
      name: 'defaultRoles',
      label: '默认角色',
      span: 24,
      tooltip: '仅在新建关联时授予。可以从清单里按 ID 或按编码选，也可以直接输入——后端两种写法都收，'
        + '且允许先配默认角色、后建角色；互斥角色冲突不会打断登录',
      component: <RoleIdOrCodeTags placeholder="选择或输入角色，可多个" />,
    },
    {
      name: 'jitEnabled',
      label: 'JIT 资料刷新',
      type: 'switch',
      initialValue: false,
      tooltip: '每次登录用上游 claim 刷新 email / mobile / nickname / displayName；不会刷新账号状态与组织归属',
    },
    {
      name: 'showOnLoginPage',
      label: '登录页展示',
      type: 'switch',
      initialValue: true,
      tooltip: '关闭后仍可以用 /sso/upstream/{code}/authorize 直接发起，只是登录页不显示按钮',
    },
    {
      name: 'sortNo',
      label: '按钮排序',
      type: 'number',
      tooltip: '登录页按钮顺序，小的在前',
    },
    {
      name: 'buttonText',
      label: '按钮文案',
      placeholder: '留空则用名称',
    },
    {
      name: 'buttonColor',
      label: '按钮主色',
      placeholder: '#000000',
      tooltip: '十六进制颜色，仅用于按钮左侧的标识色块；登录页整体为黑白风格，不建议填写高饱和色',
    },
    { name: 'logo', label: 'Logo 地址', span: 24, placeholder: 'https://…/logo.svg' },
    { name: 'icon', label: '图标标识', tooltip: '登录页按钮上的图标名，留空则只显示文字' },
    { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, initialValue: 'ACTIVE' },
  ];

  const config: CrudConfig<UpstreamIdp> = {
    title: '上游身份提供方',
    description:
      '对接IdP（钉钉 / 飞书 / 企业微信 / GitHub / 通用 OIDC 等），AUTO_BY_EMAIL 只在上游验证过邮箱时才生效。',
    api: '/api/v1/upstream-idps',
    permission: { write: 'upstream:write', delete: 'upstream:delete' },
    createText: '新增上游身份源',
    columns: [
      { title: '编码', dataIndex: 'code', width: 150, mono: true },
      { title: '名称', dataIndex: 'name', width: 170 },
      { title: '类型', dataIndex: 'typeLabel', width: 130 },
      {
        title: '关联策略',
        dataIndex: 'accountLinkPolicy',
        width: 160,
        render: (value) => POLICY_TEXT[String(value ?? '')] ?? textOf(value),
      },
      {
        title: '凭据',
        dataIndex: 'secretConfigured',
        width: 90,
        render: (value) =>
          value === true ? <StatusTag value="VERIFIED" map={{ VERIFIED: { text: '已配置' } }} /> : <Hint>未配置</Hint>,
      },
      {
        title: '登录页',
        dataIndex: 'showOnLoginPage',
        width: 90,
        render: (value) => (value === true ? '显示' : <span className="nx-faint">不显示</span>),
      },
      { title: '已关联账号', dataIndex: 'linkCount', width: 110 },
      { title: '可信域名', dataIndex: 'trustedEmailDomains', width: 160 },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      { title: '最近使用', dataIndex: 'lastUsedAt', width: 170, time: true },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [
      { name: 'type', label: '类型', type: 'select', options: typeOptions, width: 220 },
      { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 120 },
      { name: 'accountLinkPolicy', label: '关联策略', type: 'select', options: POLICY_OPTIONS, width: 260 },
      { name: 'showOnLoginPage', label: '登录页展示', type: 'select', options: SHOW_ON_LOGIN_OPTIONS, width: 140 },
    ],
    fields,
    notice: catalogError ? (
      <Alert
        type="error"
        showIcon
        title="上游类型契约加载失败"
        description={`${catalogError}。类型下拉、协议参数（config）的字段说明与「类型说明」弹窗都来自该契约，无法读取时它们全为空，新增/编辑无法填写。`}
        action={
          <Button size="small" danger onClick={loadCatalogs}>
            重试
          </Button>
        }
      />
    ) : null,
    toolbarExtra: () => <Button onClick={() => setCatalogOpen(true)}>类型说明</Button>,
    transform: (values, mode, record) => {
      const body: Record<string, unknown> = { ...values };
      if (mode === 'edit' && record && body.config == null) {
        // 整块配置被清空时 mergeSecrets 只补得回凭据键，其余键会一起丢掉，
        // 所以回填编辑前的配置，与身份源页保持一致的处理
        body.config = record.config ?? {};
      }
      if (body.attributeMapping == null) {
        body.attributeMapping = {};
      }
      return body;
    },
    actions: [
      {
        key: 'test',
        label: '自检',
        permission: 'upstream:test',
        run: async (record) => {
          setTestResult(await upstreamApi.test(record.id));
        },
      },
      {
        key: 'enable',
        label: '启用',
        permission: 'upstream:write',
        visible: (record) => record.status !== 'ACTIVE',
        confirm: { title: '启用该上游身份源？', description: '启用后它会重新出现在登录链路上。' },
        run: async (record) => {
          await patch(`/api/v1/upstream-idps/${record.id}/status`, { status: 'ACTIVE' });
          toastSuccess('已启用');
        },
      },
      {
        key: 'disable',
        label: '停用',
        permission: 'upstream:write',
        danger: true,
        visible: (record) => record.status === 'ACTIVE',
        confirm: {
          title: '停用该上游身份源？',
          description: '停用后已建立的账号关联保留，但用它登录会被当场拒绝。',
        },
        run: async (record) => {
          await patch(`/api/v1/upstream-idps/${record.id}/status`, { status: 'INACTIVE' });
          toastSuccess('已停用');
        },
      },
    ],
    detailExtra: (record) => [
      { label: '身份源 ID', value: record.id },
      { label: '类型标识', value: record.type },
      {
        label: '回调地址（登记到上游应用）',
        value: record.redirectUri ? (
          <Typography.Text className="nx-mono" copyable={{ text: record.redirectUri }} style={{ fontSize: 12 }}>
            {record.redirectUri}
          </Typography.Text>
        ) : undefined,
      },
      // 下面两项只有 SAML 上游才有：它们与上面的回调地址是同一个值的两种写法，
      // 非 SAML 记录上出现只会让人以为还得再登记点什么
      ...(record.spEntityId
        ? [
            {
              label: 'SP entityID（填进上游的 Audience / 接收方）',
              value: (
                <Typography.Text className="nx-mono" copyable={{ text: record.spEntityId }} style={{ fontSize: 12 }}>
                  {record.spEntityId}
                </Typography.Text>
              ),
            },
          ]
        : []),
      ...(record.spMetadataUrl
        ? [
            {
              label: 'SP 元数据地址（上游 IdP 直接导入它）',
              value: (
                <>
                  <Typography.Text
                    className="nx-mono"
                    copyable={{ text: record.spMetadataUrl }}
                    style={{ fontSize: 12 }}
                  >
                    {record.spMetadataUrl}
                  </Typography.Text>
                  <div style={{ marginTop: 4 }}>
                    <Hint>
                      导入该元数据即无需手工抄写 entityID 与回调地址；地址里必须带 tenant 参数，
                      因为上游是用服务端拉取它、不会带登录态。少了这个参数时，第二个租户拉到的
                      会是默认租户的元数据，而且它结构完全合法，要到第一次登录才会以 audience
                      不匹配的形式暴露。
                    </Hint>
                  </div>
                </>
              ),
            },
          ]
        : []),
      {
        label: '发起登录地址',
        value: record.authorizeUrl ? (
          <Typography.Text className="nx-mono" copyable={{ text: record.authorizeUrl }} style={{ fontSize: 12 }}>
            {record.authorizeUrl}
          </Typography.Text>
        ) : undefined,
      },
      {
        label: '已配置的凭据键',
        value: record.secretFields && record.secretFields.length > 0 ? record.secretFields.join('、') : '无',
      },
      { label: '自动建号', value: record.autoProvision },
      { label: 'JIT 资料刷新', value: record.jitEnabled },
      { label: '落地组织 ID', value: record.targetOrgId },
      {
        label: '组织落地',
        value:
          record.orgLandingMode && record.orgLandingMode !== 'OFF'
            ? LANDING_TEXT[record.orgLandingMode] ?? record.orgLandingMode
            : undefined,
      },
      { label: '部门标识来源 ID', value: record.orgSourceId },
      {
        label: '部门 claim 路径',
        value: record.orgClaimPath ? (
          <span className="nx-mono">{record.orgClaimPath}</span>
        ) : undefined,
      },
      { label: '默认角色', value: record.defaultRoles?.join('、') },
      { label: '按钮排序', value: record.sortNo },
      { label: '创建人', value: record.createdBy },
      { label: '创建时间', value: record.createdAt ? formatTime(record.createdAt) : undefined },
      {
        label: '协议参数（凭据已脱敏）',
        value: <JsonBlock value={record.config ?? {}} maxHeight={240} />,
      },
      {
        label: '属性映射',
        value: <JsonBlock value={record.attributeMapping ?? {}} maxHeight={200} />,
      },
    ],
  };

  return (
    <>
      <CrudPage<UpstreamIdp> {...config} />
      <TestResultModal result={testResult} onClose={() => setTestResult(null)} />
      <CatalogModal open={catalogOpen} catalogs={catalogs} onClose={() => setCatalogOpen(false)} />
    </>
  );
}

/** 类型契约速查：管理员在配上游应用之前要先知道自己该选哪一类、要准备什么。 */
function CatalogModal({
  open,
  catalogs,
  onClose,
}: {
  open: boolean;
  catalogs: ProviderCatalog[];
  onClose: () => void;
}) {
  const [selected, setSelected] = useState<string | undefined>();
  const catalog = catalogs.find((item) => item.type === selected);

  return (
    <Modal
      title="上游类型与配置契约"
      open={open}
      onCancel={onClose}
      footer={<Button onClick={onClose}>关闭</Button>}
      width={820}
      destroyOnHidden
    >
      {/* 该速查表是只读资料，未实现的类型同样需可查阅：下面那段「为什么不可用」
          只有选中它才出现，置灰等于把说明本身藏起来，与表单里的取舍刚好相反 */}
      <Select
        style={{ width: 320 }}
        placeholder="选择一种上游类型"
        options={catalogs.map((item) => ({
          label: item.available ? item.label || item.type : `${item.label || item.type}（暂未实现）`,
          value: item.type,
          title: item.available === false ? item.unavailableReason || '适配器尚未实现' : undefined,
        }))}
        value={selected}
        onChange={setSelected}
      />
      {catalog ? (
        <div style={{ marginTop: 14 }}>
          <KeyValue
            columns={1}
            items={[
              { label: '类型标识', value: <span className="nx-mono">{catalog.type}</span> },
              { label: '分组', value: GROUP_TEXT[catalog.group ?? ''] ?? catalog.group },
              { label: '适用场景', value: catalog.description },
              { label: '默认 scope', value: catalog.defaultScope ?? undefined },
              { label: '支持 PKCE', value: catalog.supportsPkce ? '是' : '否' },
              {
                label: '回调地址模板',
                value: catalog.redirectUriTemplate ? (
                  <span className="nx-mono">{catalog.redirectUriTemplate}</span>
                ) : undefined,
              },
              {
                label: '授权端点样例',
                value: catalog.authorizeEndpointSample ? (
                  <span className="nx-mono">{catalog.authorizeEndpointSample}</span>
                ) : undefined,
              },
            ]}
          />
          {catalog.available === false && catalog.unavailableReason ? (
            <div style={{ marginTop: 12 }}>
              <Hint>{catalog.unavailableReason}</Hint>
            </div>
          ) : null}
          {catalog.fields && catalog.fields.length > 0 ? (
            <div style={{ marginTop: 14 }}>
              <Hint>config 字段</Hint>
              <Space orientation="vertical" size={4} style={{ width: '100%', marginTop: 6 }}>
                {catalog.fields.map((field) => (
                  <Hint key={field.name}>
                    <span className="nx-mono">{field.name}</span>
                    {field.required ? '（必填）' : ''}
                    {field.secret ? '（凭据）' : ''}
                    {field.label ? ` — ${field.label}` : ''}
                    {field.help ? `：${field.help}` : ''}
                  </Hint>
                ))}
              </Space>
            </div>
          ) : null}
        </div>
      ) : (
        <div style={{ marginTop: 14 }}>
          <Hint>选择一种类型后，这里会列出它需要的全部配置项、回调地址模板与授权端点样例。</Hint>
        </div>
      )}
    </Modal>
  );
}
