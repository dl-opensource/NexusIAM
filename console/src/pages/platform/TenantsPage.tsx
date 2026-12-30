import { useState } from 'react';
import { Alert, Drawer, Form, Input, Modal, Tag, Typography } from 'antd';
import { get, post } from '@/api/client';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { Hint, MetricGrid, ToneTag } from '@/components/ui';
import { useSession } from '@/store/session';
import { formatBytes, formatTime } from '@/utils/format';
import { withTenantBase } from '@/utils/tenant';

interface TenantRow {
  id: number;
  code?: string;
  name?: string;
  displayName?: string;
  /** 主体类型，取值见 TENANT_TYPE_OPTIONS（后端 SubjectIdentity.TYPES） */
  tenantType?: string;
  /** 登记证件类型：USCC/OVERSEAS/NONE。与 socialCreditCode 是一组，单看没有意义 */
  credentialType?: string;
  /** 登记号码，后端存的是去空白、大写的归一值 */
  socialCreditCode?: string;
  /** 登记全称（营业执照/登记证书上的名称），与展示用的 name 可以不同 */
  legalName?: string;
  status?: string;
  plan?: string;
  defaultLocale?: string;
  domain?: string;
  contactName?: string;
  contactEmail?: string;
  contactPhone?: string;
  isDefault?: boolean;
  federationEnabled?: boolean;
  /** 用户数配额 */
  maxUsers?: number;
  /** 应用数配额 */
  maxApps?: number;
  /** 存储量配额（字节）。表单里按 MB 编辑，这里只放后端原值 */
  maxStorageBytes?: number;
  /** 接口速率配额（每分钟请求数） */
  maxApiRpm?: number;
  expireAt?: string;
  /** 后端判定的「已到期」。与 status 独立：状态可能仍为 ACTIVE，而服务已经不可用 */
  expired?: boolean;
  /** 距到期还有多少天，当天为 0，已过期为负数，不设到期为 undefined */
  daysToExpire?: number | null;
  /**
   * 租户门户根地址（`{基址}/t/{编码}`），后端下发。
   *
   * <p>页面不自己拼：基址、路径前缀与「什么情况下不拼」都只在后端定义一处，
   * 才保证这里复制给用户的地址与邮件里发出去的是同一个。</p>
   */
  portalUrl?: string;
  remark?: string;
  createdAt?: string;
  updatedAt?: string;
}

/**
 * GET /api/v1/tenants/{id}/stats 返回的 Map。
 *
 * <p>四类配额各是「用量 + 上限」一对，键名由后端 {@code TenantQuotaService.usage()} 定义，
 * 此处为镜像定义：任一侧改名须同步修改另一侧。</p>
 */
interface TenantStats {
  tenantId?: number;
  status?: string;
  userCount?: number;
  maxUsers?: number;
  appCount?: number;
  maxApps?: number;
  /** 已登记文件资产的 size_bytes 合计（不含图片的多尺寸变体） */
  storageBytes?: number;
  maxStorageBytes?: number;
  /** 当前 60 秒窗口内已计数的请求数 */
  apiRpmCount?: number;
  maxApiRpm?: number;
}

/** POST /api/v1/tenants/{id}/bootstrap-admin 的入参，对应后端 TenantAdminBootstrapRequest。 */
interface BootstrapAdminRequest {
  username: string;
  displayName?: string;
  email?: string;
  reason: string;
}

/**
 * 同上的返回，对应后端 TenantAdminBootstrapVO。
 *
 * <p>{@code password} 只在这一次响应里存在：后端不落明文、不写进审计 detail、不打日志，
 * 关掉结果弹窗之后没有任何接口能把它取回来，只能走「重置口令」。所以这里的 UI
 * 必须把「只此一次」说出来，而不是让人以为随时能回来查。</p>
 */
interface BootstrapAdminResult {
  tenantId: number;
  tenantCode?: string;
  tenantName?: string;
  userId: number;
  username: string;
  displayName?: string;
  email?: string;
  password: string;
  mustChangePassword: boolean;
  roleCode: string;
}

/*
 * 两条正则的口径以后端 TenantAdminBootstrapRequest 的 @Pattern / @Email 为准，
 * 前端只在提交前重复同一套校验，不是第二套规则。
 */
const USERNAME_PATTERN = /^[A-Za-z0-9._@-]{2,64}$/;
const EMAIL_PATTERN = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

const STATUS_OPTIONS = [
  { label: '活跃', value: 'ACTIVE' },
  { label: '已挂起', value: 'SUSPENDED' },
  { label: '已归档', value: 'ARCHIVED' },
];

/*
 * 两份词表的权威在后端（SubjectIdentity.TYPES / CREDENTIAL_TYPES），这两组常量只是它的镜像。
 * TenantSubjectFieldsDriftTest 会扫描本文件校验该镜像：词表一变而这里没跟上，
 * 新增下拉框就会选不出那一个类型，而后端仍可接收（后端按词表校验，未接收即表示该选项不存在）。
 */
const TENANT_TYPE_OPTIONS = [
  { label: '企业', value: 'ENTERPRISE' },
  { label: '机关单位', value: 'GOVERNMENT' },
  { label: '事业单位', value: 'PUBLIC_INSTITUTION' },
  { label: '社会组织', value: 'SOCIAL_ORG' },
  { label: '个人/个体', value: 'INDIVIDUAL' },
  { label: '其他', value: 'OTHER' },
];

const CREDENTIAL_TYPE_OPTIONS = [
  { label: '统一社会信用代码', value: 'USCC' },
  { label: '境外注册号码', value: 'OVERSEAS' },
  { label: '无登记号码', value: 'NONE' },
];

/** 按词表翻回中文；词表里没有的值原样显示，因为那正是「后端改了词表、前端还没跟上」的现场。 */
function vocabularyLabel(options: { label: string; value: string }[], value: unknown): string {
  const code = typeof value === 'string' ? value : '';
  if (!code) {
    return '-';
  }
  return options.find((option) => option.value === code)?.label ?? code;
}

const fields: CrudField[] = [
  {
    name: 'code',
    label: '租户编码',
    required: true,
    readonlyOnEdit: true,
    placeholder: 'acme',
    tooltip: '小写字母开头，只允许小写字母、数字与中划线，长度 2-64；域名解析与联邦授权都按编码引用，创建后不可修改',
  },
  { name: 'name', label: '租户名称', required: true },
  { name: 'displayName', label: '展示名称', placeholder: '登录页与门户上显示的名称' },
  {
    name: 'tenantType',
    label: '租户类型',
    type: 'select',
    required: true,
    options: TENANT_TYPE_OPTIONS,
    initialValue: 'ENTERPRISE',
    tooltip: '决定登记号码的解释方式，也决定工商对账时该主体能否被核验。创建后随时可修改',
  },
  {
    name: 'legalName',
    label: '登记全称',
    placeholder: '营业执照/登记证书上的名称',
    tooltip: '与上方「租户名称」含义不同：后者是平台内的称呼，本项是法定名称。对账以本列为准，留空即不登记',
  },
  {
    name: 'credentialType',
    label: '证件类型',
    type: 'select',
    options: CREDENTIAL_TYPE_OPTIONS,
    initialValue: 'NONE',
    tooltip: '与登记号码成对：选择类型后必须填写号码，确实没有则选「无登记号码」。号码为空时本项自动回落为「无登记号码」',
  },
  {
    name: 'socialCreditCode',
    label: '登记号码',
    placeholder: '91350100M000100Y43',
    tooltip: '按证件类型解释。统一社会信用代码为 18 位，后端会校验 GB 32100-2015 的校验位；空格会自动去掉，全平台唯一',
  },
  { name: 'plan', label: '套餐', initialValue: 'STANDARD', placeholder: 'STANDARD' },
  { name: 'defaultLocale', label: '默认语言', initialValue: 'zh-CN', placeholder: 'zh-CN' },
  { name: 'domain', label: '主域名', placeholder: 'acme.nexusiam.local', tooltip: '登录时按域名反查租户；留空即去掉已登记的域名' },
  { name: 'contactName', label: '联系人' },
  { name: 'contactEmail', label: '联系邮箱' },
  { name: 'contactPhone', label: '联系电话' },
  {
    name: 'isDefault',
    label: '默认租户',
    type: 'switch',
    initialValue: false,
    tooltip: '全平台只有一个默认租户，勾选后会取消原有默认租户的标记',
  },
  {
    name: 'federationEnabled',
    label: '允许跨租户联邦',
    type: 'switch',
    initialValue: false,
    tooltip: '关闭时其他租户无法把本租户设为联邦访问目标',
  },
  { name: 'maxUsers', label: '用户数配额', type: 'number', initialValue: 0, tooltip: '0 表示不限' },
  {
    name: 'maxApps',
    label: '应用数配额',
    type: 'number',
    initialValue: 0,
    tooltip: '0 表示不限；计的是应用注册表里的应用，新建到上限时返回「租户配额已用尽」',
  },
  {
    /*
     * 字段名故意叫 maxStorageMb 而不是 maxStorageBytes：让人在 InputNumber 里填
     * 536870912 属明显的输入错误，512 更易识别。它是纯表单字段，后端没有这一项，
     * 所以下面的 toFormValue / transform 负责字节与 MB 的换算，并保证它不会出现在请求体里。
     */
    name: 'maxStorageMb',
    label: '存储量配额 (MB)',
    type: 'number',
    initialValue: 0,
    tooltip: '单位 MB（1024 × 1024 字节），0 表示不限；只计文件资产页里登记的资产，图片的多尺寸变体不计入',
  },
  {
    name: 'maxApiRpm',
    label: '接口速率配额 (次/分)',
    type: 'number',
    initialValue: 0,
    tooltip: '每分钟允许的请求数，0 表示不限；按租户累计，控制台、开放 API 与 SSO 协议端点都计入，超限返回 429',
  },
  {
    name: 'expireAt',
    label: '到期时间',
    type: 'datetime',
    tooltip:
      '到期后该租户自动转为「已挂起」，所有请求一律被拒（403，含登录、控制台与开放 API）；把日期往后改或清空即自动恢复为「活跃」。默认租户不能设置：它承接所有不带租户标识的请求，到期会把平台管理员的登录入口一起拦住',
  },
  { name: 'remark', label: '备注', type: 'textarea', span: 24 },
];

/**
 * 租户：平台下的多租户单元，承载用户、配额与联邦开关。
 *
 * 状态流转（ACTIVE ↔ SUSPENDED → ARCHIVED）后端有严格的状态机校验，
 * 所以按当前状态只渲染合法的那几个操作，而不是把三个按钮全摆出来等后端报错。
 *
 * <p>「初始化管理员」解决的是新租户的鸡生蛋问题：租户建好之后里面一个用户都没有，
 * 而租户管理员只能由本租户的管理员授予，谁都进不去。唯一的出路是平台管理员从这里
 * 替它开第一个号（后端 {@code TenantBootstrapService}），口令系统生成、只显示一次。</p>
 */
export default function TenantsPage() {
  const { user, isPlatformAdmin, actingTenant, switchTenant } = useSession();
  const [stats, setStats] = useState<{ tenant: TenantRow; data: TenantStats } | null>(null);
  /** 非 null 时打开初始化表单，值是要建号的那个租户 */
  const [bootstrap, setBootstrap] = useState<TenantRow | null>(null);
  /** 非 null 时打开一次性口令弹窗；明文只活在这个 state 里，关闭即销毁 */
  const [created, setCreated] = useState<BootstrapAdminResult | null>(null);

  const changeStatus = (record: TenantRow, status: string, reason: string) =>
    post<void>(`/api/v1/tenants/${record.id}/status`, { status, reason });

  const config: CrudConfig<TenantRow> = {
    title: '租户',
    description:
      '平台下的租户单元：编码与域名解析、主体身份（类型 / 登记号码 / 登记全称）、四类配额（用户数 / 应用数 / 存储量 / 接口速率）、默认租户与联邦开关。自身所属的租户与当前正在操作的租户均不显示「进入该租户」，因为已处于该租户中',
    api: '/api/v1/tenants',
    permission: { write: 'tenant:write', delete: 'tenant:delete' },
    /*
     * 到期是本页唯一一个填写后会自动产生效果的字段，需在页面上说明。
     * 三项都须说明：状态会被自动修改（否则看到 SUSPENDED 的人无法得知触发来源）、
     * 修改日期会自动恢复（否则会点击「恢复」并被拒绝）、协议端点也一并停用
     * （否则会误认为只有控制台不可用、下游应用仍能继续取得令牌）。
     */
    notice: (
      <Alert
        type="info"
        showIcon
        title="到期时间会自动生效：到期后该租户自动转为「已挂起」，所有请求（含开放 API 与 SSO）一律被拒（403）"
        description="把日期延后或清空即自动恢复为「活跃」，无需再点击「恢复」；到期租户不允许手动恢复。默认租户不能设置到期，否则会连同本页面的登录入口一起拦截。"
      />
    ),
    columns: [
      { title: '租户编码', dataIndex: 'code', width: 150, mono: true },
      { title: '租户名称', dataIndex: 'name', width: 170 },
      { title: '展示名称', dataIndex: 'displayName', width: 170 },
      {
        title: '类型',
        dataIndex: 'tenantType',
        width: 110,
        render: (value) => vocabularyLabel(TENANT_TYPE_OPTIONS, value),
      },
      { title: '套餐', dataIndex: 'plan', width: 110 },
      { title: '主域名', dataIndex: 'domain', width: 200, mono: true },
      {
        /*
         * 号码与它的解释方式必须同行：只列一串 91350100M000100Y43，读的人无法判断
         * 那是大陆信用代码还是一个境外注册号，而两者的可信度不一样。
         */
        title: '登记号码',
        dataIndex: 'socialCreditCode',
        width: 200,
        render: (value, record) => <CreditCodeCell code={value} credentialType={record.credentialType} />,
      },
      {
        title: '门户入口',
        dataIndex: 'portalUrl',
        width: 250,
        render: (value) => <PortalUrlCell value={value} />,
      },
      { title: '默认语言', dataIndex: 'defaultLocale', width: 100 },
      { title: '默认租户', dataIndex: 'isDefault', width: 90 },
      { title: '允许联邦', dataIndex: 'federationEnabled', width: 90 },
      {
        /*
         * 四类上限压在一格里。拆成四列会把表宽再推出几百像素，而这张表首先要看的是
         * 「是哪个租户」；2×2 紧凑网格可完整浏览，用量数据由右侧「用量」入口查看。
         */
        title: '配额',
        dataIndex: 'maxUsers',
        width: 210,
        render: (_value, record) => <QuotaCell record={record} />,
      },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      {
        title: '到期时间',
        dataIndex: 'expireAt',
        width: 240,
        render: (value, record) => <ExpiryCell value={value} record={record} />,
      },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [
      { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 140 },
      { name: 'type', label: '类型', type: 'select', options: TENANT_TYPE_OPTIONS, width: 140 },
    ],
    fields,
    /*
     * 存储量：表单里按 MB、接口上按字节，换算只发生在这两个钩子上。
     *
     * <p>toFormValue 拿的是列表返回的整条记录（含 maxStorageBytes），transform 拿的是表单值
     * （含 maxStorageMb）。后者必须移除该项——后端 {@code TenantSaveRequest} 没有这个字段，
     * 留在请求体里只能指望 Jackson 静默忽略，而「静默忽略」正是最难发现的那类契约漂移。</p>
     */
    toFormValue: (record) => ({
      ...record,
      maxStorageMb: mbFromBytes(record.maxStorageBytes),
    }),
    transform: (values) => {
      const { maxStorageMb, ...rest } = values;
      /*
       * 选择「无登记号码」时把号码显式写成空串。表单上没有条件显隐，修改类型后
       * 号码框中的旧值仍完整留在表单里，直接提交会被后端的成对校验拒绝。
       *
       * <p>必须是空串而不能删除该项：字段整体不提交在后端表示「该列未提及、保持原值」，
       * 结果为「类型 NONE + 库中的旧号码」，同样返回 400。</p>
       */
      const body = rest.credentialType === 'NONE' ? { ...rest, socialCreditCode: '' } : rest;
      return { ...body, maxStorageBytes: bytesFromMb(maxStorageMb) };
    },
    actions: [
      {
        key: 'act-as',
        label: '进入该租户',
        /*
         * 与顶栏切换器是同一操作，只是入口位于对应行上。
         * 两个排除项各阻止一种无实际效果的切换：
         *
         * - 等于当前生效租户：已处于该租户中，再次点击只增加一条审计；
         * - 等于自身所属的租户：切换会写成「目标等于自身」的切换态，
         *   页面显示一条「正在以 X 操作」的横幅，而 X 即操作者本人。
         *   返回自身租户应使用顶栏的「我的租户」，那才是退出切换。
         *
         * 非 ACTIVE 的租户后端会拒，正好与其余操作同一个口径：只渲染合法的那几个。
         * 已到期的租户同样要挡：后端会回 TENANT_EXPIRED，不挡就是把人送到
         * 一个切不进去、切完也什么都打不开的入口。
         */
        visible: (record) =>
          isPlatformAdmin &&
          record.status === 'ACTIVE' &&
          !record.expired &&
          record.id !== actingTenant?.tenantId &&
          record.id !== user?.tenantId,
        run: async (record) => {
          await switchTenant({ id: record.id, code: record.code ?? '', name: record.name ?? record.displayName });
          // 整页重载并落到仪表盘：本页的表格里还是平台全局的租户清单，
          // 而接下来的每一步都会落在目标租户里，先把界面换干净
          window.location.assign(withTenantBase('/dashboard'));
        },
      },
      {
        key: 'stats',
        label: '用量',
        run: async (record) => {
          const data = await get<TenantStats | undefined>(`/api/v1/tenants/${record.id}/stats`);
          setStats({ tenant: record, data: data ?? {} });
        },
      },
      {
        key: 'bootstrap-admin',
        label: '初始化管理员',
        permission: 'tenant:write',
        // 后端对非 ACTIVE 的租户直接拒绝：挂起 / 归档的租户不该再长出新账号。
        // 已到期的同理——建出来的管理员一步也登录不了
        visible: (record) => record.status === 'ACTIVE' && !record.expired,
        run: (record) => setBootstrap(record),
      },
      {
        key: 'suspend',
        label: '挂起',
        permission: 'tenant:write',
        visible: (record) => record.status === 'ACTIVE',
        confirm: { title: '挂起该租户？', description: '挂起后该租户下的用户无法登录，数据保留。' },
        run: (record) => changeStatus(record, 'SUSPENDED', '管理员在控制台挂起'),
      },
      {
        key: 'resume',
        label: '恢复',
        permission: 'tenant:write',
        /*
         * 到期租户不渲染：后端会拒（恢复只会得到一行 ACTIVE 但什么都打不开的租户），
         * 而恢复它的正确动作是去改上面那个到期时间——那一步会把状态一并改回来。
         */
        visible: (record) => record.status === 'SUSPENDED' && !record.expired,
        confirm: { title: '恢复该租户为活跃状态？' },
        run: (record) => changeStatus(record, 'ACTIVE', '管理员在控制台恢复'),
      },
      {
        key: 'archive',
        label: '归档',
        permission: 'tenant:write',
        danger: true,
        visible: (record) => record.status !== 'ARCHIVED',
        confirm: { title: '归档该租户？', description: '归档是终态，后端不允许再从归档恢复。' },
        run: (record) => changeStatus(record, 'ARCHIVED', '管理员在控制台归档'),
      },
      {
        key: 'default',
        label: '设为默认',
        permission: 'tenant:write',
        visible: (record) => record.isDefault !== true,
        confirm: { title: '设为默认租户？', description: '原有的默认租户标记会被取消。' },
        run: (record) => post<void>(`/api/v1/tenants/${record.id}/default`),
      },
    ],
    detailExtra: (record) => [
      { label: '租户 ID', value: record.id },
      { label: '租户类型', value: vocabularyLabel(TENANT_TYPE_OPTIONS, record.tenantType) },
      { label: '登记全称', value: record.legalName },
      { label: '证件类型', value: vocabularyLabel(CREDENTIAL_TYPE_OPTIONS, record.credentialType) },
      { label: '登记号码', value: record.socialCreditCode },
      // 详情中给出完整地址：表格中该列为避免撑宽而做了截断
      { label: '门户入口', value: record.portalUrl },
      { label: '联系人', value: record.contactName },
      { label: '联系邮箱', value: record.contactEmail },
      { label: '联系电话', value: record.contactPhone },
      { label: '备注', value: record.remark },
      { label: '创建时间', value: record.createdAt },
    ],
  };

  return (
    <>
      <CrudPage<TenantRow> {...config} />
      <Drawer
        title={`用量统计 · ${stats?.tenant.name ?? ''}`}
        size={520}
        open={stats !== null}
        onClose={() => setStats(null)}
        destroyOnHidden
      >
        {stats ? (
          <>
            {/*
              每一格都是「用量 / 上限」：只给用量的数字看不出危险，只给上限又不知道离满还有多远。
              贴到上限时把数字染红——那时新建用户、上传文件、调 API 已经开始被拒了。
            */}
            <MetricGrid
              items={[
                {
                  label: '用户数',
                  value: stats.data.userCount ?? null,
                  tone: quotaTone(stats.data.userCount, stats.data.maxUsers),
                  hint: limitText(stats.data.maxUsers, String, '上限 '),
                },
                {
                  label: '应用数',
                  value: stats.data.appCount ?? null,
                  tone: quotaTone(stats.data.appCount, stats.data.maxApps),
                  hint: limitText(stats.data.maxApps, String, '上限 '),
                },
                {
                  label: '存储用量',
                  value: stats.data.storageBytes == null ? null : formatBytes(stats.data.storageBytes),
                  tone: quotaTone(stats.data.storageBytes, stats.data.maxStorageBytes),
                  hint: limitText(stats.data.maxStorageBytes, formatBytes, '上限 '),
                },
                {
                  label: '本分钟请求数',
                  value: stats.data.apiRpmCount ?? null,
                  tone: quotaTone(stats.data.apiRpmCount, stats.data.maxApiRpm),
                  hint: limitText(stats.data.maxApiRpm, (value) => `${value} 次/分`, '上限 '),
                },
                { label: '租户 ID', value: stats.data.tenantId ?? stats.tenant.id },
              ]}
            />
            <div style={{ marginTop: 16 }}>
              <Hint>
                租户编码 {stats.tenant.code ?? '-'}；存储只计文件资产页里登记的资产（图片的多尺寸变体不计入），
                接口速率是当前 60 秒窗口内的计数，窗口结束即归零
              </Hint>
            </div>
          </>
        ) : null}
      </Drawer>
      <BootstrapAdminModal
        tenant={bootstrap}
        onCancel={() => setBootstrap(null)}
        onCreated={(result) => {
          setBootstrap(null);
          setCreated(result);
        }}
      />
      <Modal
        title="管理员已创建"
        open={created !== null}
        onCancel={() => setCreated(null)}
        onOk={() => setCreated(null)}
        okText="我已妥善记录"
        cancelButtonProps={{ style: { display: 'none' } }}
        mask={{ closable: false }}
        /*
         * 禁掉 ESC 但留着右上角的 ✕：口令只此一次，关掉就再也取不回来。
         * ESC 是误触，✕ 是决定，两者不该有同一种代价。
         * destroyOnHidden 是为了让明文不留在 DOM 里——弹窗关掉之后，
         * 这个口令在本页面上应该一个字节都不剩。
         */
        keyboard={false}
        destroyOnHidden
      >
        <Typography.Paragraph>
          租户 <span className="nx-mono">{created?.tenantCode ?? created?.tenantId}</span> 的管理员{' '}
          <span className="nx-mono">{created?.username}</span> 已创建，初始口令如下，关闭后将不再显示：
        </Typography.Paragraph>
        <Typography.Paragraph copyable={{ text: created?.password }}>
          <span className="nx-mono" style={{ fontSize: 15 }}>{created?.password}</span>
        </Typography.Paragraph>
        <Hint>
          已授予「{created?.roleCode ?? 'TENANT_ADMIN'}」角色，首次登录时会被要求修改口令。
          请通过安全渠道转交，不要留在工单或聊天记录里。
        </Hint>
      </Modal>
    </>
  );
}

/**
 * 门户入口单元格：该列的值供直接使用，须支持复制。
 *
 * <p>显示截断、复制完整：表格中需要的是用于快速识别租户的片段，
 * 而粘贴到浏览器中必须是完整的绝对地址。无法取得后端下发的值（旧响应 / 无权限）时
 * 显示一个破折号，不在前端自行拼接备用地址，那会导致两份定义分叉。</p>
 */
function PortalUrlCell({ value }: { value: unknown }) {
  if (typeof value !== 'string' || value === '') {
    return <span className="nx-faint">-</span>;
  }
  return (
    <Typography.Text
      copyable={{ text: value }}
      ellipsis={{ tooltip: value }}
      style={{ maxWidth: 220, fontSize: 13 }}
    >
      {value}
    </Typography.Text>
  );
}

/**
 * 登记号码单元格：号码本体 + 一个说明它该怎么读的类型标签。
 *
 * <p>区分「未登记」与「未填写」：后端保证号码为空时证件类型只能是 NONE，
 * 因此空值即表示尚未登记，而非登记后该字段丢失。
 * 号码存在但类型不在词表中时（后端新增类型），标签原样显示该代码，
 * 不将未知类型解释为「境外注册号码」。</p>
 */
function CreditCodeCell({ code, credentialType }: { code: unknown; credentialType?: string }) {
  const value = typeof code === 'string' && code !== '' ? code : null;
  if (!value) {
    return <span className="nx-faint">未登记</span>;
  }
  return (
    <span style={{ whiteSpace: 'nowrap' }}>
      <span className="nx-mono" style={{ fontSize: 13 }}>{value}</span>
      <Tag style={{ marginInlineStart: 6 }}>
        {vocabularyLabel(CREDENTIAL_TYPE_OPTIONS, credentialType)}
      </Tag>
    </span>
  );
}

/**
 * 到期时间列。
 *
 * <p>后端把「状态」与「到期」分开返回（{@code status} 可能仍是 ACTIVE 而服务已不可用），
 * 这里同样分开渲染：日期是事实，标签是判读。剩余一周即变为橙色，因为续期需走商务与审批，
 * 等到「已到期」并出现大面积 403 时已来不及处理。</p>
 *
 * <p>已到期时额外带上「已挂起」：任务执行后 {@code status} 会实际变为 SUSPENDED，
 * 而阅读者看到同一行上「已挂起」与「已到期」两个词，会怀疑是否为人工挂起。
 * 两个词写在一处即可明确因果关系。</p>
 *
 * <p>不自行解析日期计算天数，直接使用后端给出的 {@code daysToExpire} / {@code expired}：
 * 浏览器时钟与服务器时钟可相差数小时，而是否到期的权威判定在服务端。</p>
 */
function ExpiryCell({ value, record }: { value: unknown; record: TenantRow }) {
  if (value == null || value === '') {
    return <span className="nx-faint">不限</span>;
  }
  const days = record.daysToExpire;
  const hint = record.expired ? (
    <ToneTag tone="error" style={{ marginInlineStart: 6 }}>
      已到期{record.status === 'SUSPENDED' ? ' · 已挂起' : ''}
    </ToneTag>
  ) : days != null && days <= 7 ? (
    <ToneTag tone="warning" style={{ marginInlineStart: 6 }}>
      {days <= 0 ? '今天到期' : `${days} 天后到期`}
    </ToneTag>
  ) : null;
  return (
    <span style={{ whiteSpace: 'nowrap' }}>
      {formatTime(String(value))}
      {hint}
    </span>
  );
}

/**
 * 「初始化租户首个管理员」表单。
 *
 * <p><b>没有口令输入框。</b>口令一律由后端按当前生效的口令策略生成，前端连候选值都看不到。
 * 让人自己想口令的结果是每个租户的第一个管理员都叫 {@code Admin@123}，
 * 而这一个账号恰好握着整个租户。</p>
 *
 * <p>操作原因是必填的：这是一次<b>跨租户写入</b>（平台管理员在其他租户内创建账号），
 * 后端会把它连同操作人一起写进哈希链审计；理由为空的话，那条记录只剩一个「谁在什么时候干了什么」，
 * 回答不了「凭什么」。</p>
 *
 * <p>{@code destroyOnHidden} + {@code preserve={false}} 双保险，理由与 CrudPage 中的相同：
 * 换一行租户再打开时，上一个人填过的用户名与原因必须一个字节都不剩。</p>
 */
function BootstrapAdminModal({
  tenant,
  onCancel,
  onCreated,
}: {
  tenant: TenantRow | null;
  onCancel: () => void;
  onCreated: (result: BootstrapAdminResult) => void;
}) {
  const [form] = Form.useForm<BootstrapAdminRequest>();
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    if (!tenant) {
      return;
    }
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setBusy(true);
    try {
      onCreated(await post<BootstrapAdminResult>(`/api/v1/tenants/${tenant.id}/bootstrap-admin`, {
        username: values.username.trim(),
        // 空串不是「没填」：发过去会在用户行上留下一个空邮箱，之后按邮箱找回密码会命中它
        displayName: values.displayName?.trim() || undefined,
        email: values.email?.trim() || undefined,
        reason: values.reason.trim(),
      }));
    } catch {
      // 拦截器已经弹出真实原因（登录名重复、用户配额已满、口令策略不达标……），
      // 表单内容留着让用户改完重试，不重置
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={tenant !== null}
      title={`初始化管理员 · ${tenant?.name ?? tenant?.code ?? ''}`}
      okText="创建管理员"
      cancelText="取消"
      confirmLoading={busy}
      onOk={() => void submit()}
      onCancel={onCancel}
      width={520}
      destroyOnHidden
      mask={{ closable: false }}
    >
      <Alert
        type="warning"
        showIcon
        style={{ marginBottom: 16 }}
        title="口令由系统生成，只在创建成功后显示一次"
        description="该账号会被授予租户管理员角色，首次登录必须修改口令。结果弹窗一关，口令无法再次查看，只能重置。"
      />
      <Form form={form} layout="vertical" preserve={false}>
        <Form.Item
          name="username"
          label="登录名"
          rules={[
            { required: true, message: '请填写登录名' },
            {
              validator: (_rule, value: string | undefined) =>
                patternRule(USERNAME_PATTERN, value, '登录名只能包含字母、数字和 . _ @ -，长度 2-64'),
            },
          ]}
        >
          <Input maxLength={64} autoComplete="off" placeholder="acme-admin" />
        </Form.Item>
        <Form.Item name="displayName" label="显示名称" rules={[{ max: 128, message: '显示名称不能超过 128 字' }]}>
          <Input maxLength={128} autoComplete="off" placeholder="租户管理员" />
        </Form.Item>
        <Form.Item
          name="email"
          label="邮箱"
          rules={[
            { max: 128, message: '邮箱不能超过 128 字' },
            {
              validator: (_rule, value: string | undefined) =>
                patternRule(EMAIL_PATTERN, value, '邮箱格式不正确'),
            },
          ]}
          extra="留空则该账号无法接收密码重置与魔法链接邮件，只能凭口令登录或由管理员重置"
        >
          <Input maxLength={128} autoComplete="off" placeholder="admin@acme.com" />
        </Form.Item>
        <Form.Item
          name="reason"
          label="操作原因"
          rules={[
            { required: true, message: '请填写操作原因' },
            { max: 512, message: '操作原因不能超过 512 字' },
          ]}
        >
          <Input.TextArea rows={3} maxLength={512} showCount placeholder="例如：为新签客户 acme 开通租户管理员" />
        </Form.Item>
      </Form>
    </Modal>
  );
}

/**
 * 选填字段的格式校验：空值一律放过，交给 {@code required} 那条规则去判。
 *
 * <p>直接用 {@code pattern} 规则的话，空串会同时触发「必填」与「格式不正确」两条红字，
 * 用户看不出自己到底漏了哪一步。</p>
 */
function patternRule(pattern: RegExp, value: string | undefined, message: string): Promise<void> {
  const text = (value ?? '').trim();
  return text === '' || pattern.test(text) ? Promise.resolve() : Promise.reject(new Error(message));
}

const MEBIBYTE = 1024 * 1024;

/**
 * 配额列：四类上限的只读摘要。
 *
 * <p>不能直接渲染原始数字：{@code 0}（不限）会被读成「一个都不许有」，语义正好相反。
 * 这里统一走 {@link limitText}，与后端「{@code 0} 是「不限」的唯一表示」同一个口径。</p>
 */
function QuotaCell({ record }: { record: TenantRow }) {
  return (
    <span
      style={{
        display: 'inline-grid',
        gridTemplateColumns: 'auto auto',
        columnGap: 12,
        rowGap: 2,
        fontSize: 12,
        whiteSpace: 'nowrap',
      }}
    >
      <span>用户 {limitText(record.maxUsers)}</span>
      <span>应用 {limitText(record.maxApps)}</span>
      <span>存储 {limitText(record.maxStorageBytes, formatBytes)}</span>
      <span>速率 {limitText(record.maxApiRpm, (value) => `${value}/分`)}</span>
    </span>
  );
}

/**
 * 上限的统一文案：{@code 0} 与缺省都是「不限」，其余交给各自的格式化。
 *
 * <p>表里要裸值、抽屉里要「上限 x」，靠 {@code prefix} 区分。两处共用一个函数，
 * 才不会再长出第二种「0 是什么意思」的解释。</p>
 */
function limitText(value?: number | null, format: (value: number) => string = String, prefix = ''): string {
  return value == null || value <= 0 ? '不限' : `${prefix}${format(value)}`;
}

/** 用量贴到上限时把数字染成告警色。不限（{@code 0}）永远不会染色。 */
function quotaTone(used?: number | null, limit?: number | null): 'danger' | undefined {
  return limit != null && limit > 0 && used != null && used >= limit ? 'danger' : undefined;
}

/**
 * 字节 → 表单里的 MB。
 *
 * <p>保留两位小数（从字节反推 MB 几乎不会正好是整数），但正的配额<b>不允许</b>被舍入为 0：
 * 0 在此处的含义是「不限」，一次四舍五入即会消除上限。0.01 MB 这类值精度较低，
 * 但仍是一个真实限制，且实际不会为租户配置 10 KB 的存储配额。</p>
 */
function mbFromBytes(bytes?: number | null): number {
  if (bytes == null || bytes <= 0) {
    return 0;
  }
  return Math.max(0.01, Math.round((bytes / MEBIBYTE) * 100) / 100);
}

/** MB → 字节。清空输入框（null）与显式填 0 一样，都是「不限」。 */
function bytesFromMb(value: unknown): number {
  const mb = typeof value === 'number' ? value : Number(value ?? 0);
  if (!Number.isFinite(mb) || mb <= 0) {
    return 0;
  }
  return Math.round(mb * MEBIBYTE);
}
