import { useMemo, useState } from 'react';
import { Avatar, Button, Modal, TreeSelect, Typography, Upload } from 'antd';
import { DownloadOutlined, UploadOutlined, UserOutlined } from '@ant-design/icons';
import { get, post } from '@/api/client';
import { IamFieldUsage } from '@/api/meta';
import { loadOrgTreeQuietly, toOrgTreeData } from '@/api/org';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { IamFieldMultiSelect } from '@/components/IamFieldSelect';
import { OrgTreeFilter } from '@/components/OrgTreeFilter';
import { notFoundOf, useOptionSource } from '@/components/optionSource';
import { Hint, KeyValue } from '@/components/ui';
import { UserMfaResetModal, type MfaResetSubject } from '@/pages/identity/UserMfaResetModal';
import { UserOrgsDrawer, type UserOrgSubject } from '@/pages/identity/UserOrgsDrawer';
import { UserRolesDrawer, type UserRoleSubject } from '@/pages/identity/UserRolesDrawer';
import { useSession } from '@/store/session';
import { downloadFile } from '@/utils/download';
import { formatTime } from '@/utils/format';
import { toastSuccess } from '@/store/feedback';

interface UserRow {
  id: number;
  /** 对外主体标识；应用在「sub 来源」里选 UUID 时，令牌里的 sub 就是这一串 */
  uuid?: string;
  username?: string;
  displayName?: string;
  /** 头像地址（永久代理路径）。列表里只读展示 —— 只有本人在「个人设置」里能改 */
  avatar?: string;
  status?: string;
  lockedUntil?: string;
  primaryOrgId?: number;
  platformAdmin?: boolean;
  failedLoginCount?: number;
  passwordChangedAt?: string;
  passwordExpiredAt?: string;
  mustChangePassword?: boolean;
  mfaEnabled?: boolean;
  mfaEnrolledFactors?: string;
  lastLoginIp?: string;
  externalId?: string;
  /** 扩展属性；列表接口回传的是脱敏值（masked=1 的字段形如 3****8） */
  attributes?: Record<string, unknown>;
  remark?: string;
  createdAt?: string;
}

interface ImportResult {
  total: number;
  created: number;
  updated: number;
  failed: number;
  errors?: string[];
}

const STATUS_OPTIONS = [
  { label: '待激活', value: 'PENDING_ACTIVATION' },
  { label: '活跃', value: 'ACTIVE' },
  { label: '已挂起', value: 'SUSPENDED' },
  { label: '已离职', value: 'OFFBOARDED' },
];

const USER_TYPE_OPTIONS = [
  { label: '正式员工', value: 'EMPLOYEE' },
  { label: '外包/合同工', value: 'CONTRACTOR' },
  { label: '服务账号', value: 'SERVICE' },
  { label: '访客', value: 'GUEST' },
];

const GENDER_OPTIONS = [
  { label: '男', value: 'MALE' },
  { label: '女', value: 'FEMALE' },
  { label: '未知', value: 'UNKNOWN' },
];

/**
 * 导入模板固定携带的表头。后端 UserController.templateHeader 对缺 username 的表头直接拒绝，
 * 报错为「CSV 导入表头必须包含 username：导入器按登录名识别账号，缺少该列每一行都会以
 * 『username 不能为空』失败」。因此界面上不提供移除该项的入口，而不是在下载时才返回该错误。
 */
const IMPORT_REQUIRED_COLUMNS = ['username'];

/**
 * 用户目录。
 *
 * 左右分栏：左栏是组织树，右栏是名单。选中一个组织即筛出该组织连同全部子组织下的人员。
 * 组织是层级的，管理员需要的是「研发部有多少人」，而不是「研发部这一层有几个直属账号」。
 * 兼职归属同样计入（后端 {@code UserService.applyOrgScope} 读取 {@code nxi_user_org}，
 * 不只是 {@code primary_org_id}），否则「组织绑定」抽屉中刚绑定的用户在树上筛选不出，
 * 表现为绑定未生效。
 *
 * 生命周期流转（挂起/启用/离职）与解锁都是独立操作而不并入编辑表单，因为它们是安全动作：
 * 需要二次确认、需要写审计，混在「保存」中既容易误触也无法体现操作后果。
 *
 * 分配角色同理使用抽屉而不是编辑表单：它调用 subject-roles 接口而不是用户接口，权限点也不同，
 * 且「主体角色」页要求手填主体 ID。从该行进入时主体已确定，再次抄写 ID 只会引入抄错风险。
 */
export default function UsersPage() {
  const { hasPermission, isPlatformAdmin, user: currentUser } = useSession();
  // POST /users/import 与 GET /users/import-template 在 ApiAccessRules 中同为 user:import，
  // 下载模板按钮按同一权限点控制，保证可见该按钮的用户一定能调用接口
  const canImport = hasPermission('user:import');
  // 导出整份用户目录单列 user:export，不挂在 user:read 上：只读角色能看到列表，
  // 但把全租户的登录名、邮箱与手机号一次性拉成 CSV 带走是另一回事
  const canExport = hasPermission('user:export');
  // 揭开脱敏字段的每一次读取，后端都会在哈希链上写一条 user.attributes_unmasked 审计（记下字段名与操作人）。
  // UserService.canViewUnmasked 只放行平台管理员、租户管理员与本人，且无权时不报错、只原样回脱敏值——
  // 所以按钮必须按同一套规则渲染：向无权限者提供点击后仍只返回 3****8 的「查看明文」，属于无实际作用的按钮。
  const canRevealUnmasked = (recordId: number) =>
    isPlatformAdmin || currentUser?.tenantAdmin === true || currentUser?.id === recordId;
  // 组织树只取一次，左栏的筛选树与编辑表单里的「主组织」下拉共用同一份：
  // 各取一次就是两个互不知情的副本，一边刷新另一边还停在旧数据上。
  // 取不到也不阻断用户管理：左栏自己摊出原因与重试，主组织下拉退回空候选。
  const orgSource = useOptionSource(loadOrgTreeQuietly);
  const orgTreeData = useMemo(() => toOrgTreeData(orgSource.items), [orgSource.items]);
  // 左栏选中的组织。它不进工具栏的 draft，而是走 CrudPage 的 externalQuery ——
  // 「重置」清的是工具栏里那些输入框，不应把左栏上仍高亮的组织一并清除
  const [orgFilter, setOrgFilter] = useState<number | null>(null);
  const [generated, setGenerated] = useState<{ username: string; password: string } | null>(null);
  const [imported, setImported] = useState<ImportResult | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [importing, setImporting] = useState(false);
  const [importColumns, setImportColumns] = useState<string[]>(IMPORT_REQUIRED_COLUMNS);
  const [roleSubject, setRoleSubject] = useState<UserRoleSubject | null>(null);
  const [orgSubject, setOrgSubject] = useState<UserOrgSubject | null>(null);
  const [mfaSubject, setMfaSubject] = useState<MfaResetSubject | null>(null);

  const orgPicker = (
    <TreeSelect
      showSearch
      treeNodeFilterProp="title"
      treeDefaultExpandAll
      style={{ width: '100%' }}
      treeData={orgTreeData}
      placeholder="选择主组织"
      // 加载中 / 失败原因 / 真的没有组织，三种情况不能说成同一句「暂无数据」
      notFoundContent={notFoundOf(orgSource, '本租户还没有组织', '无匹配项')}
    />
  );

  const fields: CrudField[] = [
    { name: 'username', label: '登录名', required: true, readonlyOnEdit: true, placeholder: '登录时使用，创建后不可修改' },
    { name: 'rawPassword', label: '初始口令', type: 'password', mode: 'create', placeholder: '留空则不设置，需用户自助注册或重置' },
    { name: 'email', label: '邮箱', placeholder: '用于找回密码与邮件通知' },
    { name: 'mobile', label: '手机号' },
    { name: 'mobileCountryCode', label: '手机区号', initialValue: '+86' },
    { name: 'displayName', label: '显示名' },
    { name: 'realName', label: '真实姓名' },
    { name: 'nickname', label: '昵称' },
    { name: 'gender', label: '性别', type: 'select', options: GENDER_OPTIONS },
    { name: 'birthDate', label: '出生日期', type: 'date' },
    { name: 'employeeNo', label: '工号' },
    { name: 'jobTitle', label: '职位' },
    { name: 'hireDate', label: '入职日期', type: 'date' },
    { name: 'leaveDate', label: '离职日期', type: 'date', mode: 'edit' },
    { name: 'userType', label: '身份类型', type: 'select', options: USER_TYPE_OPTIONS, initialValue: 'EMPLOYEE' },
    { name: 'status', label: '账号状态', type: 'select', options: STATUS_OPTIONS, mode: 'create', initialValue: 'ACTIVE' },
    {
      name: 'primaryOrgId',
      label: '主组织',
      component: orgPicker,
      tooltip: '此处不可清空主组织；增减该用户所属的组织或解除归属，请使用列表行的「组织绑定」。',
    },
    { name: 'locale', label: '界面语言', initialValue: 'zh-CN', placeholder: 'zh-CN / en-US' },
    { name: 'timezone', label: '时区', initialValue: 'Asia/Shanghai' },
    {
      name: 'mustChangePassword',
      label: '首次登录须改口令',
      type: 'switch',
      mode: 'create',
      initialValue: true,
      span: 24,
    },
    { name: 'remark', label: '备注', type: 'textarea', span: 24 },
  ];

  const config: CrudConfig<UserRow> = {
    title: '用户目录',
    description: '管理用户信息',
    api: '/api/v1/users',
    permission: { write: 'user:write', delete: 'user:delete' },
    sidebar: <OrgTreeFilter source={orgSource} value={orgFilter} onChange={setOrgFilter} />,
    // 后端 UserQuery.includeSubOrgs 默认 true，所以这里只需传 orgId：
    // 子树展开在服务器上做，它靠 nxi_org.path 的物化路径一次查完，
    // 前端把几百个子组织 ID 拼成 query string 只会撞 URL 长度上限
    externalQuery: { orgId: orgFilter ?? undefined },
    columns: [
      {
        title: '头像',
        dataIndex: 'avatar',
        width: 64,
        // 只读，且必须只读：编辑表单不渲染头像输入，提交的 avatar 恒为 null，
        // 后端 UserService.FORM_CLEARABLE_FIELDS 也刻意排除了该列。头像只有本人能在
        // 「个人设置」中修改，管理员在此处看到的始终是本人上传的图片。
        render: (value, record) => {
          const src = typeof value === 'string' && value.trim() ? value : undefined;
          const name = record.displayName?.trim() || record.username?.trim() || '';
          return (
            <Avatar size={28} src={src}>
              {name ? name.charAt(0).toUpperCase() : <UserOutlined />}
            </Avatar>
          );
        },
      },
      { title: '登录名', dataIndex: 'username', width: 150, mono: true },
      { title: '显示名', dataIndex: 'displayName', width: 140 },
      { title: '邮箱', dataIndex: 'email', width: 210 },
      { title: '手机号', dataIndex: 'mobile', width: 140 },
      { title: '主组织', dataIndex: 'primaryOrgName', width: 160 },
      { title: '状态', dataIndex: 'status', width: 100, status: true },
      { title: '身份类型', dataIndex: 'userType', width: 110 },
      { title: '最近登录', dataIndex: 'lastLoginAt', width: 170, time: true },
    ],
    filters: [
      { name: 'status', label: '账号状态', type: 'select', options: STATUS_OPTIONS, width: 130 },
      { name: 'userType', label: '身份类型', type: 'select', options: USER_TYPE_OPTIONS, width: 140 },
    ],
    fields,
    actions: [
      {
        key: 'orgs',
        label: '组织绑定',
        // 入口按 user:read 控制，不按 user:write：打开抽屉只读 GET /users/{id}/orgs（user:read），
        // 写权限只作用于保存按钮（PUT，user:write）。用户的完整多组织归属在其他位置不可见，
        // 详情抽屉只带 primaryOrgName 一个主组织。按 user:write 门禁会把「只读审计员查看某人
        // 隶属哪些组织」这一被允许的操作整体隐藏。没有 user:write 时抽屉自身渲染为只读态。
        permission: 'user:read',
        run: (record) => {
          setOrgSubject({
            id: record.id,
            username: record.username,
            displayName: record.displayName,
            primaryOrgId: record.primaryOrgId,
          });
        },
      },
      {
        key: 'roles',
        label: '分配角色',
        // 抽屉打的是 /api/v1/subject-roles 与 /api/v1/roles，不是用户接口，所以按 role:read 控制：
        // 写成 user:* 的话，仅管理用户而不管理授权的用户进入后会看到整屏 403
        permission: 'role:read',
        run: (record) => {
          setRoleSubject({ id: record.id, username: record.username, displayName: record.displayName });
        },
      },
      {
        key: 'reset',
        label: '重置口令',
        permission: 'user:reset-password',
        confirm: {
          title: '重置该用户的登录口令？',
          description: '系统会生成随机口令并要求用户下次登录时修改，需通过安全渠道转交。',
        },
        run: async (record) => {
          const password = await post<string | null>(`/api/v1/users/${record.id}/reset-password`, { mustChange: true });
          if (password) {
            setGenerated({ username: record.username ?? String(record.id), password });
          }
        },
      },
      {
        key: 'mfaReset',
        label: '重置 MFA',
        // 权限点是 mfa:reset 而不是 user:write：拿掉别人的第二因子与改他的资料是两件事，
        // 服务台角色持有前者。后端两层都校验 mfa:reset，这里跟着同码。
        permission: 'mfa:reset',
        danger: true,
        // 刻意不按 mfaEnabled 收窄：未验证的 TOTP 半成品绑定与未用完的恢复码都不体现在这个标志上，
        // 按它隐藏按钮会让「认证器扫了码但没输过验证码」这种最常见的求助场景没有入口
        run: (record) => {
          setMfaSubject({ id: record.id, username: record.username, displayName: record.displayName });
        },
      },
      {
        key: 'unlock',
        label: '解锁',
        permission: 'user:write',
        visible: (record) => Boolean(record.lockedUntil),
        confirm: { title: '解除该账号的登录锁定？' },
        run: (record) => post<void>(`/api/v1/users/${record.id}/unlock`),
      },
      {
        key: 'suspend',
        label: '挂起',
        permission: 'user:write',
        danger: true,
        visible: (record) => record.status === 'ACTIVE' || record.status === 'PENDING_ACTIVATION',
        confirm: { title: '挂起该账号？', description: '挂起后无法登录，已有会话会被终止。' },
        run: (record) => changeStatus(record.id, 'SUSPENDED', '管理员挂起'),
      },
      {
        /*
         * 自助注册且开启「注册后需验证」时，账号一律落在 PENDING_ACTIVATION：
         * 「启用」只对 SUSPENDED 显示，编辑表单中的状态又是 create-only（后端 update 不读取），
         * 缺少该行时管理员能筛出「待激活」却无法操作，而门户提示为
         * 「账号需管理员激活后即可登录」，责任在控制台却没有对应入口。
         * 使用已有的 POST /users/{id}/status：状态机本就允许 PENDING_ACTIVATION → ACTIVE，
         * 成功后清除登录失败计数、写入一条 user.activated 审计与事件，无需前端另行实现。
         */
        key: 'pendingActivate',
        label: '激活',
        permission: 'user:write',
        visible: (record) => record.status === 'PENDING_ACTIVATION',
        confirm: {
          title: '激活该账号？',
          description: '激活后该账号立即可登录，本次注册设置的口令不变。',
        },
        run: (record) => changeStatus(record.id, 'ACTIVE', '管理员激活'),
      },
      {
        key: 'activate',
        label: '启用',
        permission: 'user:write',
        visible: (record) => record.status === 'SUSPENDED',
        confirm: { title: '恢复该账号为活跃状态？' },
        run: (record) => changeStatus(record.id, 'ACTIVE', '管理员恢复'),
      },
      {
        key: 'offboard',
        label: '离职',
        permission: 'user:write',
        danger: true,
        visible: (record) => record.status !== 'OFFBOARDED',
        confirm: { title: '办理离职？', description: '账号进入离职状态并回收访问权限，数据仍保留以便审计。' },
        run: (record) => changeStatus(record.id, 'OFFBOARDED', '管理员办理离职'),
      },
    ],
    toolbarExtra: (context) => (
      <>
        {/* 导入入口整体按 canImport 控制，而不是只控制弹窗内的「下载模板」：
            弹窗内的「上传 CSV 并导入」调用 POST /users/import，其自身没有 gate，
            允许进入即等于提供一个点击后必然返回 403 的按钮。入口关闭后弹窗也无法打开 */}
        {canImport ? (
          <Button
            icon={<UploadOutlined />}
            onClick={() => {
              setImportColumns([...IMPORT_REQUIRED_COLUMNS]);
              setImportOpen(true);
            }}
          >
            导入 CSV
          </Button>
        ) : null}
        {canExport ? (
          <Button
            icon={<DownloadOutlined />}
            onClick={() =>
              // 与列表同口径：把当前生效的查询条件（含左栏选中的组织）一并带上。
              // 遗漏时管理员在左栏筛出「后端组 12 人」而导出的是全租户名单，
              // 且该 CSV 会离开系统
              void downloadFile('/api/v1/users/export', context.query, 'users.csv').catch(() => {
                // 拦截器已提示失败原因
              })
            }
          >
            导出 CSV
          </Button>
        ) : null}
        {/* 导入弹窗挂在 toolbarExtra 的返回值中，而不是页面根部：导入成功后需刷新列表，
            而 context.reload 只在此处可用；用 ref 传出则需在渲染期写 ref，
            属于已知的反模式，不应再增加一处 */}
        <Modal
          title="导入用户 CSV"
          open={importOpen}
          onCancel={() => setImportOpen(false)}
          width={680}
          mask={{ closable: false }}
          footer={[
            <Button key="close" onClick={() => setImportOpen(false)}>
              关闭
            </Button>,
          ]}
        >
          <Hint style={{ display: 'block' }}>
            表头名必须与导入器识别的列逐字一致：CSV 中出现无法识别的表头时，它会被当作扩展属性键校验，
            失败的不是该列，而是整份文件中的每一行。请先选列下载模板，再向模板中填写数据。
          </Hint>
          <div style={{ marginTop: 12 }}>
            <IamFieldMultiSelect
              mode="multiple"
              usage={IamFieldUsage.csvImport}
              value={importColumns}
              onChange={(next) => {
                // username 不接受移除：允许移除的结果只能是下载被拦截或上传后被后端拒绝，
                // 因此始终保留该项。各列的具体约束（留空不清空、日期格式、状态机）见候选行说明
                if (next.includes('username')) {
                  setImportColumns(next);
                }
              }}
              style={{ width: '100%' }}
            />
          </div>
          <Hint style={{ display: 'block', marginTop: 6 }}>
            username 固定保留：导入器按登录名识别账号，缺少该列每一行都会以「username 不能为空」失败。
          </Hint>
          <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
            {canImport ? (
              <Button
                icon={<DownloadOutlined />}
                onClick={() =>
                  void downloadFile(
                    '/api/v1/users/import-template',
                    { columns: importColumns.join(',') },
                    'nexusiam-user-import.csv',
                  ).catch(() => {
                    // 拦截器已提示失败原因
                  })
                }
              >
                下载模板
              </Button>
            ) : null}
            <Upload
              accept=".csv,text/csv"
              showUploadList={false}
              disabled={importing}
              customRequest={async ({ file, onSuccess, onError }) => {
                const body = new FormData();
                body.append('file', file as File);
                // 几千行的导入要跑好几秒，按钮不给 loading 就等于让人以为没点上，
                // 再点一次就是同一份文件并发导入两遍，同一批行互相盖
                setImporting(true);
                try {
                  const result = await post<ImportResult>('/api/v1/users/import', body);
                  if ((result?.failed ?? 0) > 0) {
                    setImported(result);
                  } else {
                    toastSuccess(`导入完成：新增 ${result?.created ?? 0}，更新 ${result?.updated ?? 0}`);
                  }
                  onSuccess?.(result);
                  setImportOpen(false);
                  context.reload();
                } catch (error) {
                  onError?.(error instanceof Error ? error : new Error('导入失败'));
                } finally {
                  setImporting(false);
                }
              }}
            >
              <Button type="primary" icon={<UploadOutlined />} loading={importing}>
                上传 CSV 并导入
              </Button>
            </Upload>
          </div>
          <Hint style={{ display: 'block', marginTop: 8 }}>
            下载的模板只有表头、没有示例数据行：模板中若带示例行，它会与真实数据一起被导入，
            目录中即多出一个虚假账号。登录名已存在的行按更新处理、不存在的按新建处理，不会重复建号。
          </Hint>
        </Modal>
        {/* 组织绑定抽屉也挂在 toolbarExtra：保存后需刷新列表的「主组织」列，而 context.reload 只在此处可用，
            理由与上面的导入弹窗一致：用 ref 传出则需在渲染期写 ref，属于已知的反模式 */}
        <UserOrgsDrawer
          user={orgSubject}
          onClose={() => setOrgSubject(null)}
          onSaved={context.reload}
        />
        {/* MFA 重置弹窗同理：重置后列表的「多因素认证」列需同步更新，否则服务台会误认为未生效 */}
        <UserMfaResetModal
          subject={mfaSubject}
          onClose={() => setMfaSubject(null)}
          onDone={context.reload}
        />
      </>
    ),
    detailExtra: (record) => [
      { label: '平台管理员', value: record.platformAdmin ? '是' : '否' },
      { label: '锁定至', value: record.lockedUntil ? formatTime(record.lockedUntil) : null },
      { label: '连续失败次数', value: record.failedLoginCount },
      { label: '口令最近修改', value: record.passwordChangedAt ? formatTime(record.passwordChangedAt) : null },
      { label: '口令过期时间', value: record.passwordExpiredAt ? formatTime(record.passwordExpiredAt) : null },
      { label: '须修改口令', value: record.mustChangePassword ? '是' : '否' },
      { label: '多因素认证', value: record.mfaEnabled ? record.mfaEnrolledFactors || '已开启' : '未开启' },
      { label: '最近登录 IP', value: record.lastLoginIp ? <span className="nx-mono">{record.lastLoginIp}</span> : null },
      {
        label: '用户 UUID',
        // 只读、可复制、不脱敏：它不是凭据，是系统生成且不可复用的标识符，与 id 同级。
        // 但必须看得见——应用的「sub 来源」选 UUID 时令牌里的 sub 就是这一串，
        // 身份源的 uuid 映射与匹配键也用其核对；一个读不到值的标识符等于不存在。
        value: record.uuid ? (
          <Typography.Text className="nx-mono" style={{ fontSize: 12 }} copyable={{ text: record.uuid }}>
            {record.uuid}
          </Typography.Text>
        ) : null,
      },
      { label: '外部 ID', value: record.externalId },
      {
        label: '扩展属性',
        // key 绑定 record.id：详情抽屉不关就切到另一行时强制换一个新实例，
        // 已揭开的明文不会残留到下一个用户
        value: (
          <UserAttributesView
            key={record.id}
            userId={record.id}
            masked={record.attributes}
            canReveal={canRevealUnmasked(record.id)}
          />
        ),
      },
      { label: '备注', value: record.remark },
      { label: '创建时间', value: record.createdAt ? formatTime(record.createdAt) : null },
    ],
  };

  return (
    <>
      <CrudPage<UserRow> {...config} />
      <UserRolesDrawer user={roleSubject} onClose={() => setRoleSubject(null)} />
      <Modal
        title="口令已重置"
        open={generated !== null}
        onCancel={() => setGenerated(null)}
        onOk={() => setGenerated(null)}
        okText="我已妥善记录"
        cancelButtonProps={{ style: { display: 'none' } }}
        // 明文口令只显示一次，因此关闭后必须从 DOM 中移除：antd Modal 默认只隐藏不卸载，
        // 不写 destroyOnHidden 时该口令会一直留在页面中，可通过 DevTools 读取
        destroyOnHidden
        // 误点遮罩 / 误按 Esc 即导致口令丢失，只能再次重置（用户需再修改一次口令）
        mask={{ closable: false }}
        keyboard={false}
      >
        <Typography.Paragraph>
          用户 <span className="nx-mono">{generated?.username}</span> 的新口令如下，关闭后将不再显示：
        </Typography.Paragraph>
        <Typography.Paragraph copyable={{ text: generated?.password }}>
          <span className="nx-mono" style={{ fontSize: 15 }}>{generated?.password}</span>
        </Typography.Paragraph>
        <Hint>请通过安全渠道转交给用户，其首次登录时会被要求修改口令。</Hint>
      </Modal>
      <Modal
        title="导入结果"
        open={imported !== null}
        onCancel={() => setImported(null)}
        onOk={() => setImported(null)}
        okText="知道了"
        cancelButtonProps={{ style: { display: 'none' } }}
      >
        <Typography.Paragraph>
          共 {imported?.total ?? 0} 条：新增 {imported?.created ?? 0}，更新 {imported?.updated ?? 0}，失败{' '}
          {imported?.failed ?? 0} 条。
        </Typography.Paragraph>
        <pre className="nx-mono" style={{ maxHeight: 260, overflow: 'auto', fontSize: 12 }}>
          {(imported?.errors ?? []).join('\n')}
        </pre>
      </Modal>
    </>
  );
}

async function changeStatus(id: number, status: string, reason: string) {
  await post<void>(`/api/v1/users/${id}/status`, { status, reason });
  toastSuccess('状态已更新');
}

/**
 * 用户详情里的扩展属性视图，也是全站唯一提供「查看明文」的地方（只在详情，不在列表）。
 *
 * <p>详情默认展示的是列表接口带来的脱敏值（{@code unmasked=false}，形如 {@code 3****8}）；只有点击了
 * 「查看明文」才单独发一次 {@code GET /users/{id}?unmasked=true}，把返回的明文属性换进本地 state。
 * 后端 {@code UserService.get} 对每一次真正揭开脱敏字段的读取都会写一条 {@code user.attributes_unmasked}
 * 哈希链审计（含被查看的字段名与操作人），因此这里刻意做成「每次查看都需显式点击」，
 * 而不是打开详情就自动拉明文——一次点击就是一条署了管理员名字的审计记录。</p>
 *
 * <p>明文只活在本组件的 state 里：详情抽屉 {@code destroyOnHidden}，关闭即卸载，state 随之销毁；
 * 既不打进 {@code console}，也不存进任何模块级变量。父组件还给本组件钉了 {@code key=record.id}，
 * 不关抽屉直接切到另一行时会换成全新实例，明文不会串到下一个人身上。「隐藏明文」只是把本地值换回
 * 脱敏副本，不再发请求，因此不会平白多写一条审计。</p>
 */
function UserAttributesView({
  userId,
  masked,
  canReveal,
}: {
  userId: number;
  masked?: Record<string, unknown>;
  canReveal: boolean;
}) {
  const [attrs, setAttrs] = useState<Record<string, unknown> | undefined>(masked);
  const [revealed, setRevealed] = useState(false);
  const [busy, setBusy] = useState(false);

  const entries = Object.entries(attrs ?? {});

  const reveal = async () => {
    setBusy(true);
    try {
      const full = await get<{ attributes?: Record<string, unknown> }>(`/api/v1/users/${userId}`, {
        unmasked: true,
      });
      setAttrs(full?.attributes ?? {});
      setRevealed(true);
    } catch {
      // 拦截器已弹出失败原因；保持脱敏态，按钮留在原地供重试
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      {entries.length === 0 ? (
        <Hint>无扩展属性</Hint>
      ) : (
        <KeyValue
          columns={1}
          items={entries.map(([key, value]) => ({
            label: key,
            value: value == null ? null : String(value),
          }))}
        />
      )}
      {canReveal && entries.length > 0 ? (
        <div style={{ marginTop: 8 }}>
          {revealed ? (
            <Button
              size="small"
              onClick={() => {
                setAttrs(masked);
                setRevealed(false);
              }}
            >
              隐藏明文
            </Button>
          ) : (
            <Button size="small" loading={busy} onClick={() => void reveal()}>
              查看明文
            </Button>
          )}
          <div style={{ marginTop: 4 }}>
            <Hint>
              {revealed
                ? '当前为明文，仅存于本地，关闭详情后清除。'
                : '查看明文会单独拉取一次；确有脱敏字段被揭开时，审计日志会留下一条含字段名的记录。'}
            </Hint>
          </div>
        </div>
      ) : null}
    </div>
  );
}
