import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Button, Form, Input, InputNumber, Modal, Select, Switch, TreeSelect } from 'antd';
import { describeAppId, loadAppOptions, toAppOptions, type AppOption } from '@/api/app';
import { get, patch, post } from '@/api/client';
import { IamFieldUsage } from '@/api/meta';
import { toOrgTreeData, type OrgTreeSelectNode, type OrgVO } from '@/api/org';
import { CrudPage, type CrudConfig, type CrudField, type FormValues } from '@/components/CrudPage';
import { AttributeMapEditor, FieldMappingEditor } from '@/components/FieldMappingEditor';
import { IamFieldMultiSelect } from '@/components/IamFieldSelect';
import { Hint, JsonBlock, KeyValue, StatusTag } from '@/components/ui';
import { toastError, toastSuccess } from '@/store/feedback';
import { formatTime } from '@/utils/format';

interface Capabilities {
  full: boolean;
  incremental: boolean;
  org: boolean;
  authorization: boolean;
  push: boolean;
  remoteDelete: boolean;
  paging: boolean;
}

/** 后端 SourceTypeVO：类型清单与配置契约全部由它给出，页面不维护第二份类型枚举。 */
interface SourceTypeMeta {
  type: string;
  available: boolean;
  capabilities: Capabilities | null;
  required: { label: string; anyOf: string[] }[];
  knownKeys: string[];
  sensitiveKeys: string[];
  /**
   * 该类型在 reverse_push_config（独立列，不是 config）里专有的键。
   *
   * <p>目前所有类型都是空数组：SCIM / 企微 / 飞书 / 钉钉的推送参数本就写在 config 中，
   * 而 DATABASE 的五个平铺用户推送键已随统一对象配置一并删除（其归属为
   * {@code config.objects.USER}）。保留该列作为契约下发通道：
   * 后端为某个类型增加专有推送键时，界面无需改代码即可将其列入白名单。</p>
   */
  pushKeys: string[];
  /**
   * 六类对象在 config.objects 下的同步契约，顺序即同步执行顺序；
   * 不支持统一对象配置的类型是空数组。
   *
   * 「有哪些块、哪几类是关系类、入站定位字段是哪些」全部来自该下发数据
   * （后端源头是 ObjectSyncConfig，即保存期闸门读取的同一份），页面不手写第二份清单。
   * 复制清单会导致后端增加一类对象时界面必然遗漏，或界面提示的必填项与闸门不一致。
   */
  objectTypes: ObjectSyncTypeMeta[];
  /**
   * 六类数据分类（{@code data_types}）在本类型下的可选性。
   *
   * <p>与 {@link #objectTypes} 不同：objectTypes 只在支持统一对象配置的类型（DATABASE）
   * 下非空，表示「config.objects 中有哪些块」；dataTypes 六个类型恒下发，表示「该类型能否同步
   * 用户 / 组织 / 角色……」。判据来自后端 {@code SourceTypeVO.dataTypes}，页面不手写枚举。</p>
   */
  dataTypes: DataTypeMeta[];
}

/** 后端 SourceTypeVO.DataTypeVO：一类数据分类的可选性与说明。 */
interface DataTypeMeta {
  /** 分类取值，写进 data_types 的原样拼法（大写）。 */
  type: string;
  /** 中文标签。 */
  label: string;
  /** 勾选后这一类要做什么、靠哪块配置驱动。 */
  description: string;
  /** 本类型能不能同步这一类。 */
  supported: boolean;
  /** 不支持时的原因；支持时为空。 */
  reason: string | null;
}

interface ObjectSyncTypeMeta {
  /** config.objects 下的块键，写进配置时原样使用（大写）。 */
  objectType: string;
  /** 中文标签。 */
  label: string;
  /** 关系类：主键列要填两个（两端各一个），其余类只填一个。 */
  relation: boolean;
  /** 入站定位字段，外层「都要满足」、内层「满足其一」。 */
  inboundKeys: string[][];
  /** 词表里只对入站有意义的字段，出站不会写回它们。 */
  inboundOnlyFields: string[];
}

/** 后端 ConnectionTestVO：连不上不是异常，success=false + 结构化原因。 */
interface ConnectionTest {
  success: boolean;
  type?: string;
  sourceId?: number | null;
  sourceCode?: string | null;
  durationMs?: number;
  message?: string;
  errorType?: string | null;
  details?: Record<string, unknown> | null;
  suggestions?: string[];
  checkedAt?: string;
}

/** 后端 ScheduledJobVO；GET /{id}/schedule 的 data 为 null 表示从未配置过 cron。 */
interface ScheduledJob {
  id: number;
  jobKey?: string;
  jobName?: string;
  targetId?: number;
  cronExpression?: string | null;
  fixedDelayMs?: number | null;
  concurrentAllowed?: boolean;
  lastRunAt?: string | null;
  lastRunStatus?: string | null;
  lastRunMessage?: string | null;
  nextRunAt?: string | null;
  runCount?: number | null;
  failCount?: number | null;
  enabled: boolean;
  armed: boolean;
}

interface IdentitySourceRow {
  id: number;
  code?: string;
  name?: string;
  type?: string;
  direction?: string;
  syncMode?: string;
  conflictStrategy?: string;
  mergeFields?: string[];
  /** 数据分类（data_types），VO 下发为数组；空 / null 表示不按分类过滤、连接器能力全跑。 */
  dataTypes?: string[] | null;
  cronExpression?: string | null;
  autoCreateUser?: boolean;
  autoDisableUser?: boolean;
  autoDeleteUser?: boolean;
  targetOrgId?: number | null;
  /** 角色 / 权限点同步落地的应用；null 表示 IAM 平台自身（app_id = 0） */
  targetAppId?: number | null;
  reversePushEnabled?: boolean;
  config?: Record<string, unknown> | null;
  fieldMapping?: Record<string, unknown> | null;
  reversePushConfig?: Record<string, unknown> | null;
  webhookSecretSet?: boolean;
  lastSyncAt?: string | null;
  lastSyncStatus?: string | null;
  status?: string;
  capabilities?: Capabilities | null;
  scheduleArmed?: boolean;
  nextRunAt?: string | null;
  syncing?: boolean;
  runningJobId?: number | null;
  createdBy?: string;
  createdAt?: string;
  updatedAt?: string;
}

const DIRECTION_OPTIONS = [
  { label: '入站拉取（源 → IAM）', value: 'INBOUND' },
  { label: '出站推送（IAM → 源）', value: 'OUTBOUND' },
  { label: '双向', value: 'BIDIRECTIONAL' },
];

/** 列表与详情里的方向列用它翻译；直接渲染枚举等于把 INBOUND/BIDIRECTIONAL 摊给管理员看。 */
const DIRECTION_TEXT: Record<string, string> = {
  INBOUND: '入站拉取',
  OUTBOUND: '出站推送',
  BIDIRECTIONAL: '双向',
};

/**
 * 反向推送的通用键与取值范围，逐条对应后端契约，不是界面自己定的。
 *
 * <p>键名取自 {@code SourceConfigValidator.PUSH_COMMON_KEYS}，范围取自
 * {@code validatePushConfig}（batchSize ≤ {@code SyncEngine.MAX_PUSH_BATCH_SIZE}，
 * maxUsers / maxObjects ≤ 1_000_000），缺省值取自 {@code SyncEngine.DEFAULT_PUSH_BATCH_SIZE}、
 * {@code OutboundUserSelector.DEFAULT_MAX_PUSH_USERS} 与
 * {@code OutboundObjectAssembler.DEFAULT_MAX_PUSH_OBJECTS}。界面上能填、后端却静默夹小的值
 * 不会生效，所以这里把上限做成 InputNumber 的硬边界。</p>
 */
const PUSH_COMMON_KEYS = ['scope', 'batchSize', 'maxUsers', 'maxObjects'];

const PUSH_SCOPE_OPTIONS = [
  { label: '仅本源已绑定的用户（LINKED）', value: 'LINKED' },
  { label: '落地组织子树（ORG）', value: 'ORG' },
  { label: '全租户（TENANT）', value: 'TENANT' },
];

const PUSH_BATCH_SIZE_MAX = 2000;
const PUSH_MAX_USERS_MAX = 1_000_000;

/**
 * 统一配置（{@code config.objects}）之前的用户推送平铺键，已从后端契约里删除。
 *
 * <p>保留该名单不是为了渲染输入框，而是为存量配置指明迁移位置：这几个键现在会落进
 * 「无法识别的键」里被整单拒绝，而白名单提示只说得出「不在这个类型的推送契约里」，
 * 说不出这些值该搬到哪去 —— 那是用户自己的数据，指不清路等于让他去翻源码。</p>
 */
const LEGACY_USER_PUSH_KEYS = [
  'table',
  'primaryKeyColumn',
  'columnMapping',
  'statusValueActive',
  'statusValueDisabled',
];

/**
 * {@code config.objects.<类型>} 六块各自用的 IAM 字段词表。
 *
 * <p>六份词表彼此独立（后端 {@code OutboundFields} 与 {@code DatabasePushPlan.PUSH_FIELDS}）：
 * 组织有 parentCode 而没有 username，角色权限关系连一个可推的 ID 都没有，用户类还多出
 * {@code attributes.<属性名>} 与两个只用于入站的字段。串用任何两份的后果都是下拉框里出现
 * 保存时必定被拒的名字 —— 那比不给下拉框更糟。</p>
 *
 * <p>块清单本身来自 {@code meta.objectTypes}，这里只提供 usage；某个类型后端下发了、
 * 这里却没有对应 usage 时退化成不给下拉（见 {@link usageOf}），不是崩掉整个表单。</p>
 */
const OBJECT_BLOCK_USAGE: Record<string, string> = {
  ORG: IamFieldUsage.syncPushOrg,
  USER: IamFieldUsage.syncPushSource,
  USER_ORG: IamFieldUsage.syncPushUserOrg,
  PERMISSION: IamFieldUsage.syncPushPermission,
  ROLE: IamFieldUsage.syncPushRole,
  ROLE_PERMISSION: IamFieldUsage.syncPushRolePermission,
};

const OBJECT_BLOCK_PLACEHOLDERS: Record<string, { table: string; key: string; column: string }> = {
  ORG: { table: '例如 v_departments', key: '例如 dept_no', column: '例如 dept_name' },
  USER: { table: '例如 v_employees', key: '例如 emp_no', column: '例如 emp_email' },
  USER_ORG: {
    table: '例如 v_user_departments',
    key: '输入目标列名后回车，两端各一个，例如 emp_no 与 dept_no',
    column: '例如 primary_flag',
  },
  PERMISSION: { table: '例如 v_permissions', key: '例如 perm_id', column: '例如 perm_name' },
  ROLE: { table: '例如 v_roles', key: '例如 role_id', column: '例如 role_name' },
  ROLE_PERMISSION: {
    table: '例如 v_role_permission',
    key: '输入目标列名后回车，两端各一个，例如 role_id 与 perm_id',
    column: '例如 effect',
  },
};

const FALLBACK_PLACEHOLDERS = { table: '目标表名', key: '主键列', column: '目标列名' };

function usageOf(objectType: string): string | undefined {
  return OBJECT_BLOCK_USAGE[objectType];
}

function placeholdersOf(objectType: string): { table: string; key: string; column: string } {
  return OBJECT_BLOCK_PLACEHOLDERS[objectType] ?? FALLBACK_PLACEHOLDERS;
}

/**
 * 面板会编辑的块内键；块内其余的键原样保留并显示出来，不静默丢弃。
 *
 * <p>{@code statusValueActive / statusValueDisabled} 只给用户那一类摆出来：状态值映射由
 * {@code DatabasePushPlan.values(OutboundUser)} 消费，另外五类的出站计划根本不读它们，
 * 摆出来就是给一个后端不读的键 —— 管理员填了、界面上也显示着、写出去的却还是 IAM 的原值。</p>
 */
function blockFieldsOf(objectType: string): string[] {
  const fields = ['table', 'primaryKeyColumn', 'columnMapping', 'sourceQuery'];
  if (objectType === 'USER') {
    fields.push('statusValueActive', 'statusValueDisabled');
  }
  return fields.map((key) => key.toLowerCase());
}

/**
 * 被 {@code config.objects} 取代的历史键：整句 SELECT 与按类型分开的列映射。
 *
 * <p>连接器 {@code resolveQuery} / {@code resolveColumns} 的口径是<b>统一块优先</b>，
 * 历史键只在对应块未提供读取来源时兜底。因此两处都填写时，管理员修改的可能是不生效的那一份配置，
 * 表现为修改无效果，而配置界面上两份均正常显示。这里逐项列出仍在生效范围内的历史键，
 * 并说明哪一份会被忽略。</p>
 */
const LEGACY_READ_KEYS: { objectType: string; keys: string[] }[] = [
  { objectType: 'ORG', keys: ['orgQuery', 'orgSql', 'orgColumnMapping'] },
  { objectType: 'USER', keys: ['userQuery', 'userSql', 'columnMapping'] },
  { objectType: 'USER_ORG', keys: ['userOrgQuery', 'userOrgSql', 'userOrgColumnMapping'] },
  { objectType: 'PERMISSION', keys: ['permissionQuery', 'permissionSql', 'permissionColumnMapping'] },
  { objectType: 'ROLE', keys: ['roleQuery', 'roleSql', 'roleColumnMapping'] },
  {
    objectType: 'ROLE_PERMISSION',
    keys: ['rolePermissionQuery', 'rolePermissionSql', 'rolePermissionColumnMapping'],
  },
];

const SYNC_MODE_OPTIONS = [
  { label: '全量（FULL）', value: 'FULL' },
  { label: '增量（INCREMENTAL）', value: 'INCREMENTAL' },
  { label: '实时（REALTIME，源侧回调触发）', value: 'REALTIME' },
];

const CONFLICT_OPTIONS = [
  { label: '源优先（SOURCE_WINS）', value: 'SOURCE_WINS' },
  { label: 'IAM 优先（IAM_WINS）', value: 'IAM_WINS' },
  { label: '字段级合并（FIELD_MERGE）', value: 'FIELD_MERGE' },
];

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
];

const LAST_SYNC_OPTIONS = [
  { label: '成功', value: 'SUCCESS' },
  { label: '部分成功', value: 'PARTIAL' },
  { label: '失败', value: 'FAILED' },
  { label: '已取消', value: 'CANCELLED' },
];

/** PARTIAL 不在 StatusTag 的内置映射里，不补上就会在列表里显示英文原码。 */
const SYNC_STATUS_MAP = { PARTIAL: { text: '部分成功', color: 'warning' } };

const CAPABILITY_TEXT: { key: keyof Capabilities; label: string }[] = [
  { key: 'full', label: '全量' },
  { key: 'incremental', label: '增量' },
  { key: 'org', label: '组织树' },
  { key: 'authorization', label: '角色与权限点' },
  { key: 'push', label: '反向推送' },
  { key: 'remoteDelete', label: '远端删除' },
  { key: 'paging', label: '分页拉取' },
];

/**
 * 各类型连接配置的可用示例，只作为表单里的填写提示。
 *
 * 键名严格取自 SourceConfigValidator 的 knownKeys——写错一个键后端会以
 * 「存在无法识别的键」整单拒绝，示例给错比不给更糟。
 */
const CONFIG_EXAMPLES: Record<string, string> = {
  LDAP: JSON.stringify(
    {
      url: 'ldap://ldap.example.com:389',
      baseDn: 'ou=people,dc=example,dc=com',
      bindDn: 'cn=svc-iam,ou=services,dc=example,dc=com',
      bindPassword: '此处填绑定口令',
      userFilter: '(objectClass=inetOrgPerson)',
      orgFilter: '(objectClass=organizationalUnit)',
      pageSize: 500,
      matchKeys: ['externalId', 'username', 'email'],
      // 缺省关闭：开启后登录页会拿用户输入的域口令去目录 bind，只有已建立关联的账号走这条路
      allowDirectoryBind: false,
    },
    null,
    2,
  ),
  AD: JSON.stringify(
    {
      url: 'ldaps://dc01.corp.example.com:636',
      baseDn: 'dc=corp,dc=example,dc=com',
      bindDn: 'cn=svc-iam,cn=Users,dc=corp,dc=example,dc=com',
      bindPassword: '此处填绑定口令',
      userFilter: '(objectClass=user)',
      orgFilter: '(objectClass=organizationalUnit)',
      accountControlAttribute: 'userAccountControl',
      pageSize: 500,
      allowDirectoryBind: false,
    },
    null,
    2,
  ),
  DINGTALK: JSON.stringify(
    {
      appKey: 'dingxxxxxxxxxxxxxxxx',
      appSecret: '此处填应用 AppSecret',
      language: 'zh_CN',
      maxRecordsPerDept: 200,
      rootDeptName: '总公司',
    },
    null,
    2,
  ),
  FEISHU: JSON.stringify(
    {
      appId: 'cli_xxxxxxxxxxxxxxxx',
      appSecret: '此处填应用 App Secret',
      userIdType: 'open_id',
      departmentIdType: 'open_department_id',
      maxRecordsPerDept: 200,
    },
    null,
    2,
  ),
  WECOM: JSON.stringify(
    {
      corpId: 'wwxxxxxxxxxxxxxxxx',
      corpSecret: '此处填通讯录同步 Secret',
      rootDeptId: 1,
      fetchChild: true,
    },
    null,
    2,
  ),
  SCIM: JSON.stringify(
    {
      baseUrl: 'https://idp.example.com/scim/v2',
      bearerToken: '此处填 Bearer Token',
      usersPath: '/Users',
      groupsPath: '/Groups',
      count: 100,
      syncGroups: true,
      groupsAsOrgs: true,
    },
    null,
    2,
  ),
  CSV: JSON.stringify(
    {
      fileUrl: 'https://files.example.com/hr/users.csv',
      charset: 'UTF-8',
      delimiter: ',',
      hasHeader: true,
      maxFileBytes: 20971520,
    },
    null,
    2,
  ),
  DATABASE: JSON.stringify(
    {
      url: 'jdbc:mysql://db.example.com:3306/hr?useSSL=false',
      driver: 'com.mysql.cj.jdbc.Driver',
      username: 'hr_rw',
      password: '此处填数据库口令',
      // 增量水位列。它必须同时被 objects.USER 的列映射映射到 lastModified：
      // 未提供 userQuery 时系统按「SELECT <映射到的列> FROM <表名>」生成读取语句，
      // 再包一层 WHERE <incrementalColumn> > ?，该列不在内层 SELECT 中即报「未知列」
      incrementalColumn: 'updated_at',
      fetchSize: 500,
      // 六类对象各一块，入站与出站共用同一份「表名 + 主键列 + 列映射」，只需配置一次。
      // 块是否存在即开关：整块删除 = 该类既不入站也不出站。
      // 只填 sourceQuery（不填 table）= 该类只入站读取、不出站推送。
      objects: {
        ORG: {
          table: 'v_departments',
          primaryKeyColumn: 'dept_no',
          // externalId 是组织的入站定位字段，缺了每一行都会被跳过
          columnMapping: { externalId: 'dept_no', name: 'dept_name', parentExternalId: 'parent_no' },
        },
        USER: {
          table: 'v_employees',
          primaryKeyColumn: 'emp_no',
          // externalId 或 username 至少映射一个，否则每一行用户都会被跳过
          columnMapping: {
            externalId: 'emp_no',
            username: 'login_name',
            displayName: 'full_name',
            email: 'email',
            mobile: 'mobile',
            status: 'emp_status',
            hireDate: 'hire_date',
            lastModified: 'updated_at',
          },
          // IAM 的启用/停用状态写成目标库的什么值；留空用 ACTIVE / SUSPENDED
          statusValueActive: '1',
          statusValueDisabled: '0',
        },
        USER_ORG: {
          table: 'v_user_departments',
          // 关系类要填两个键列（两端各一个）
          primaryKeyColumn: ['emp_no', 'dept_no'],
          columnMapping: {
            userExternalId: 'emp_no',
            orgExternalId: 'dept_no',
            primaryFlag: 'is_primary',
            jobTitle: 'position',
          },
        },
        PERMISSION: {
          table: 'v_permissions',
          primaryKeyColumn: 'perm_id',
          // 权限点的入站定位字段是 externalId 与 code，两个都要映射；
          // 同一份映射里两个 IAM 字段不能指向同一个目标列，所以这里要两列
          columnMapping: { externalId: 'perm_id', code: 'perm_code', name: 'perm_name' },
        },
        ROLE: {
          table: 'v_roles',
          primaryKeyColumn: 'role_id',
          columnMapping: { externalId: 'role_id', code: 'role_code', name: 'role_name' },
        },
        ROLE_PERMISSION: {
          table: 'v_role_permission',
          primaryKeyColumn: ['role_id', 'perm_id'],
          // 两端取的值必须与上面 ROLE / PERMISSION 块映射出的 externalId 一致，
          // 不一致时每条关系都解析不出 IAM 主键，只在同步明细中留下一条汇总
          columnMapping: { roleExternalId: 'role_id', permissionExternalId: 'perm_id', effect: 'effect' },
        },
      },
    },
    null,
    2,
  ),
};

/** 后端新增连接器时这里可能还没有示例，按契约的必填分组拼骨架，至少键名不会给错。 */
function exampleOf(meta?: SourceTypeMeta): string {
  if (!meta) {
    return '{}';
  }
  const preset = CONFIG_EXAMPLES[meta.type.toUpperCase()];
  if (preset) {
    return preset;
  }
  const skeleton: Record<string, string> = {};
  meta.required.forEach((group) => {
    const key = group.anyOf[0];
    if (key) {
      skeleton[key] = `<${group.label}>`;
    }
  });
  return JSON.stringify(skeleton, null, 2);
}

function capabilityText(capabilities?: Capabilities | null): string {
  if (!capabilities) {
    return '连接器未注册，当前不可用';
  }
  const supported = CAPABILITY_TEXT.filter((item) => capabilities[item.key]).map((item) => item.label);
  return supported.length > 0 ? supported.join(' / ') : '无声明能力';
}

const SECTION_LINE = 'var(--nx-line-width, 1px) solid var(--nx-line)';

/**
 * 读 config.matchKeys。
 *
 * 后端 SyncEngine 与 IdentitySourceService 都是「数组与逗号分隔字符串都接受」，
 * 库里两种写法都真实存在，只接受数组会使字符串写法的配置在此处显示为空——
 * 空又被读成「没配过、走默认优先级」，于是管理员照着默认值排了一遍顺序，
 * 保存时却把原有的字符串覆盖掉了。
 */
function matchKeysOf(config: Record<string, unknown> | null): string[] {
  if (!config) {
    return [];
  }
  const raw = config.matchKeys;
  const list = Array.isArray(raw)
    ? raw.map((item) => String(item ?? '').trim())
    : typeof raw === 'string'
      ? raw.split(',').map((item) => item.trim())
      : [];
  return list.filter((item) => item !== '');
}

/**
 * 把连接配置文本域里的内容读成对象；读不出对象就返回 null。
 *
 * 返回 null 时匹配键下拉框必须整个停用，而不是显示成空：文本域里正写着半截 JSON，
 * 下拉框一改动就只能整段序列化回去，等于替管理员把还没写完的其它键一起冲掉。
 * 数组虽然也是合法 JSON，但 SourceConfigValidator 只接受对象，同样按「改不动」处理。
 */
function configObjectOf(text: string | undefined): Record<string, unknown> | null {
  const trimmed = (text ?? '').trim();
  if (trimmed === '') {
    return {};
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/**
 * 连接配置输入框：除了 JSON 文本域，还把当前所选类型的契约（必填分组、支持的键、凭据键）
 * 与一份可用示例一起显示在框下方。类型支持统一对象配置时（后端下发的 {@code objectTypes} 非空），
 * 再挂一块六类对象的结构化编辑器 —— 那些块写的仍然是 {@code config.objects}，
 * 与文本域是同一份数据的两个视图。
 *
 * 这些信息只能从 GET /types 拿，而 CrudPage 的 tooltip 是构建表单时就固定的字符串，
 * 无法跟随类型下拉变化——所以走 field.component，用 Form.useWatch 读当前类型。
 */
function ConfigField({
  sourceTypes,
  value,
  onChange,
}: {
  sourceTypes: SourceTypeMeta[];
  value?: string;
  onChange?: (next: string) => void;
}) {
  const form = Form.useFormInstance();
  // useWatch 的返回类型随重载解析可能是 any 也可能是 Store，不做断言，直接交给 String 处理
  const selected = Form.useWatch('type', form);
  const meta = sourceTypes.find((item) => item.type === String(selected ?? '').toUpperCase());
  const example = exampleOf(meta);
  const config = configObjectOf(value);
  // 只配了部分数据分类时，config.objects 只展示勾了的那几块（空 = 全部）
  const dataTypeFilter = selectedDataTypesOf(Form.useWatch('dataTypes', form));

  /**
   * 空选 = 把 matchKeys 这个键整个删掉，绝不写成 []。
   *
   * SourceConfigValidator.validateCommon 对空数组是整单拒绝
   * （「config.matchKeys 必须是非空的字符串数组或逗号分隔字符串」），
   * 而 MatchKeyResolver.normalize 里「没配过」的正确表达是键不存在——那时才走默认优先级。
   * 两种「空」在后端语义不同，界面仅提供一个清空动作，须对应到可通过校验的取值。
   */
  const applyMatchKeys = (next: string[]) => {
    if (config === null) {
      return;
    }
    const draft: Record<string, unknown> = { ...config };
    if (next.length === 0) {
      delete draft.matchKeys;
    } else {
      draft.matchKeys = next;
    }
    onChange?.(JSON.stringify(draft, null, 2));
  };

  /**
   * 本域口令登录开关写的是同一个 config JSON，与文本域是同一份数据的两个视图。
   * JSON 还没写对时不动它：整段序列化回去会把管理员没写完的其它键一起冲掉，理由同 applyMatchKeys。
   */
  const applyAllowDirectoryBind = (next: boolean) => {
    if (config === null) {
      return;
    }
    onChange?.(JSON.stringify({ ...config, allowDirectoryBind: next }, null, 2));
  };

  return (
    <div>
      <Input.TextArea
        rows={9}
        className="nx-mono"
        value={value}
        placeholder={example}
        onChange={(event) => onChange?.(event.target.value)}
      />
      <div style={{ marginTop: 6, display: 'flex', gap: 12, alignItems: 'flex-start' }}>
        <Hint style={{ flex: 1 }}>
          {meta
            ? `必填：${meta.required.map((group) => `${group.label}（${group.anyOf.join(' / ')} 任填一个）`).join('；') || '无'}`
            : '先选择身份源类型，这里会列出该类型的必填项与支持的全部配置键'}
        </Hint>
        <Button size="small" disabled={!meta} onClick={() => onChange?.(example)}>
          填入示例
        </Button>
      </div>
      {meta ? (
        <div style={{ marginTop: 4 }}>
          <Hint>支持的键：{meta.knownKeys.join('、')}</Hint>
        </div>
      ) : null}
      {meta && meta.sensitiveKeys.length > 0 ? (
        <div style={{ marginTop: 4 }}>
          <Hint>
            凭据键（{meta.sensitiveKeys.join('、')}）加密落库，任何接口都只回显 ******；编辑时保留 ******
            或把该键删掉都表示沿用原值。
          </Hint>
        </div>
      ) : null}
      <div style={{ marginTop: 10, paddingTop: 10, borderTop: SECTION_LINE }}>
        <div style={{ color: 'var(--nx-muted)', fontSize: 12, marginBottom: 6 }}>
          匹配键 config.matchKeys
        </div>
        {config === null ? (
          <Hint>连接配置目前不是合法的 JSON 对象，先把上面的 JSON 改对，这里才能编辑匹配键。</Hint>
        ) : (
          <>
            <IamFieldMultiSelect
              mode="multiple"
              usage={IamFieldUsage.matchKey}
              style={{ width: '100%' }}
              value={matchKeysOf(config)}
              onChange={applyMatchKeys}
              placeholder="留空表示不写入该键，后端按默认优先级 externalId → username → email → mobile 识别账号"
            />
            <Hint>
              顺序即优先级：点选先后即识别账号的先后，命中第一个即停止，因此应把最可靠的一档放在最前面。
              候选外的名字 MatchKeyResolver 只会 log.debug 跳过，配置虽已保存但每轮同步都退回默认优先级，
              表现为大面积重复建号。保存时 SourceConfigValidator 也会整单拒绝，因此这里不提供候选外的选项。
              清空等于不写入 matchKeys 键（写空数组会被后端判为非法），效果为使用上述默认优先级。
            </Hint>
          </>
        )}
      </div>
      {meta && (meta.type === 'LDAP' || meta.type === 'AD') ? (
        <div style={{ marginTop: 10, paddingTop: 10, borderTop: SECTION_LINE }}>
          <div style={{ color: 'var(--nx-muted)', fontSize: 12, marginBottom: 6 }}>
            允许用本域口令登录 config.allowDirectoryBind
          </div>
          {config === null ? (
            <Hint>连接配置当前不是合法的 JSON 对象，需先修正上方 JSON，此处才能编辑该开关。</Hint>
          ) : (
            <>
              <Switch checked={config.allowDirectoryBind === true} onChange={applyAllowDirectoryBind} />
              <Hint>
                仅对已同步进本平台且建立了关联的账号生效；口令不会被本平台保存，也不会被强制改密闸门拦截
                （这些账号的口令由域自行管理）。缺省关闭，关闭时登录行为与原有行为完全一致。
                注意：本地口令优先于域口令。为这类账号手工设置过本地口令时，登录优先使用本地口令，
                域侧改密与禁用不再立即生效。如需以域为准，不应为这些账号设置本地口令。
              </Hint>
            </>
          )}
        </div>
      ) : null}
      {meta && meta.objectTypes.length > 0 ? (
        <div style={{ marginTop: 10, paddingTop: 10, borderTop: SECTION_LINE }}>
          <div style={{ color: 'var(--nx-muted)', fontSize: 12, marginBottom: 6 }}>
            对象同步配置 config.objects（入站与出站共用同一份表名 + 主键 + 列映射）
          </div>
          <ObjectsField meta={meta} config={config} selectedDataTypes={dataTypeFilter} onChange={onChange} />
        </div>
      ) : null}
    </div>
  );
}

/**
 * 读推送配置里的一个键，大小写不敏感。
 *
 * <p>后端 {@code SourceConfigValidator.lookupIgnoreCase} 与 {@code DatabasePushPlan.text}
 * 都按键名不区分大小写取值，库中确实存在 {@code Scope} / {@code TABLE} 这类写法。
 * 前端只识别 camelCase 时，这类存量值既不会显示在面板中，又因小写后命中白名单
 * 而出现在「无法识别的键」里，即管理员看到空白而后端读取到值。</p>
 */
function pushValueOf(config: Record<string, unknown>, key: string): unknown {
  const lower = key.toLowerCase();
  const hit = Object.keys(config).find((item) => item.toLowerCase() === lower);
  return hit === undefined ? undefined : config[hit];
}

/**
 * 写回一个键，同时把大小写变体收敛为规范拼法。
 *
 * <p>不收敛时，修改一次 scope 会同时留下 {@code scope} 与 {@code Scope} 两个键，
 * 后端取到哪个由 Map 的遍历顺序决定，导致配置显示正确而运行结果不稳定。</p>
 *
 * <p>空值一律删键而不是写空串：后端「未配置」的正确表达是键不存在
 * （{@code validatePushScope} 对空 scope 直接放行、由选择器兜底为 LINKED，
 * 而 {@code statusValueActive} 留空才使用 {@code DatabasePushPlan} 的默认值）。</p>
 */
function withPushValue(config: Record<string, unknown>, key: string, next: unknown): Record<string, unknown> {
  const lower = key.toLowerCase();
  const draft: Record<string, unknown> = {};
  Object.keys(config).forEach((item) => {
    if (item.toLowerCase() !== lower) {
      draft[item] = config[item];
    }
  });
  if (next === null || next === undefined || (typeof next === 'string' && next.trim() === '')) {
    return draft;
  }
  draft[key] = next;
  return draft;
}

/** 是一个能结构化编辑的 JSON 对象吗；数组、字符串、标量一律 null。 */
function recordValueOf(raw: unknown): Record<string, unknown> | null {
  return raw !== null && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : null;
}

/**
 * 把一个记录里的 {@code columnMapping} 从 JSON 文本归一成 JSON 对象。
 *
 * <p>两处共用：{@code config.objects} 下六个块里各一份 {@code columnMapping}，以及存量
 * {@code reversePushConfig} 根上可能仍保留的那一份（已删除的平铺用户推送键之一，
 * 现在会被后端当成无法识别的键拒绝，但面板不替他改写内容）。</p>
 *
 * <p>解析不出来时原样留着、不清空：那是管理员正在手改的半份内容，
 * 静默丢掉比让后端明确报错更糟。</p>
 */
function objectifyColumnMapping(record: Record<string, unknown>): Record<string, unknown> {
  const raw = pushValueOf(record, 'columnMapping');
  if (typeof raw !== 'string') {
    return record;
  }
  const text = raw.trim();
  if (text === '') {
    return withPushValue(record, 'columnMapping', null);
  }
  try {
    const parsed: unknown = JSON.parse(text);
    return recordValueOf(parsed) === null ? record : withPushValue(record, 'columnMapping', parsed);
  } catch {
    return record;
  }
}

/**
 * 把 {@code columnMapping} 从 JSON 文本归一成 JSON 对象。
 *
 * <p>{@code AttributeMapEditor} 的口径是「值就是一串 JSON 文本」——那是对的，它服务的另外几处
 * 都是 CrudPage 的顶层 {@code type: 'json'} 字段，提交前由 {@code toPayload} 统一解析。
 * 但 {@code config} 与 {@code reversePushConfig} 自己已经是一个对象，把文本原样嵌进去，载荷就成了
 * {@code columnMapping: "{…}"}；后端 {@code ObjectSyncConfig.parseColumnMapping} 与
 * {@code DatabasePushPlan.parseColumnMapping} 都只接受 Map，于是整单拒绝：
 * 「columnMapping 必须是 JSON 对象（当前类型: String）」。面板上每一行都填得好好的，
 * 保存却报错，管理员没有任何线索。</p>
 *
 * <p>六个块用的是同一个编辑器、犯的是同一个错，所以必须一起归一：只处理顶层的话，
 * 用户那块能存进去、组织那块仍被拒，而报错文本只说「columnMapping」，
 * 管理员看不出说的是哪一块。</p>
 */
function objectifyObjectBlocks(config: Record<string, unknown>): Record<string, unknown> {
  const blocks = recordValueOf(pushValueOf(config, 'objects'));
  if (blocks === null) {
    // objects 不存在、或存量值不是对象时原样留着：非对象的值由后端点名拒绝
    // （「objects 必须是 JSON 对象」），面板替他删掉就是替他丢一份配置
    return config;
  }
  let changed = false;
  const draft: Record<string, unknown> = {};
  Object.keys(blocks).forEach((key) => {
    const block = recordValueOf(blocks[key]);
    if (block === null) {
      draft[key] = blocks[key];
      return;
    }
    const objectified = objectifyColumnMapping(block);
    if (Object.keys(objectified).length === 0) {
      // 空块删键而不是留 {}：后端把 {} 读成「这一类不同步」，与块不存在等价，
      // 但界面上块仍存在、库中也存着一份空对象，管理员无法判断其是否生效
      changed = true;
      return;
    }
    if (objectified !== block) {
      changed = true;
    }
    draft[key] = objectified;
  });
  if (!changed) {
    return config;
  }
  // 使用 withPushValue 而不是直接赋值：同时把 Objects 这类大小写变体收敛为规范拼法
  return withPushValue(config, 'objects', Object.keys(draft).length === 0 ? null : draft);
}

function pushTextOf(config: Record<string, unknown>, key: string): string {
  const raw = pushValueOf(config, key);
  if (raw === null || raw === undefined) {
    return '';
  }
  return typeof raw === 'string' ? raw : JSON.stringify(raw);
}

/**
 * 把 {@code columnMapping} 的原值摊成 {@code AttributeMapEditor} 要的 JSON 文本。
 *
 * <p>已经是对象时按两空格重排 —— 与编辑器自己序列化出来的格式一致，
 * 于是它内部「父级换了一份文本才重解析」的判断不会误触发，行不会在打字时被重挂载。</p>
 */
function mappingTextOf(raw: unknown): string {
  if (raw === null || raw === undefined) {
    return '';
  }
  return typeof raw === 'string' ? raw : JSON.stringify(raw, null, 2);
}

/**
 * 读键列，两种形态都认：单列的字符串与多列的字符串数组。
 *
 * <p>写回去时形态由对象类型决定（关系类是数组、其余是字符串），但读必须两种都认：
 * 配置是加密存在库里的，管理员完全可能手写过 JSON，只接受一种就会把另一种显示为空 ——
 * 空又被读成「没配过」，下一次编辑即把其写入的值覆盖。</p>
 */
function keyColumnsOf(raw: unknown): string[] {
  const list: string[] = Array.isArray(raw)
    ? raw.map((item) => (item === null || item === undefined ? '' : String(item)))
    : typeof raw === 'string'
      ? raw.split(/[,，]/)
      : [];
  return list.map((item) => item.trim()).filter((item) => item !== '');
}

/**
 * 键列填写状态的中文提示；返回空串表示没什么要说的。
 *
 * <p>{@code relation} 取自后端下发的契约（{@code ObjectSyncConfig.RELATION_TYPES}）。
 * 关系类只填一个键列<b>不会</b>被保存期拦下 —— 后端刻意不做这道闸门，因为客户方确实可能有
 * 以代理主键定位的关系表 —— 所以这里必须把后果说清楚：目标表上那条唯一约束通常覆盖两列，
 * 只按一列判冲突，「一个用户属于三个组织」就会被压成一行。</p>
 */
function keyWarningOf(title: string, relation: boolean, count: number): string {
  if (relation) {
    if (count === 0) {
      return '还没填键列：关系行靠这两列定位，缺了就无法 UPSERT。';
    }
    if (count === 1) {
      return `关系类要填两个键列（两端各一个）：只填 ${title} 的一端时，目标表上通常没有对应的唯一约束，`
        + '每轮同步都会插出一条新行；如果那张表确实以代理主键定位，就填代理主键列。';
    }
    return count > 2 ? `当前填了 ${count} 个键列，会一起进冲突判定；关系行通常只需要两个。` : '';
  }
  if (count === 0) {
    // 这一句不是提示而是必然：填了表名却没填主键列，保存时 ObjectSyncConfig 整单拒绝
    return '还没填键列：填了表名就必须给主键列，否则保存会被拒绝（缺它就无法定位目标行）。';
  }
  return count > 1 ? '这个块只要一个键列：逗号在这里不是分隔符，含逗号的值保存时会被判为非法标识符。' : '';
}

function pushNumberOf(raw: unknown): number | undefined {
  if (raw === null || raw === undefined || String(raw).trim() === '') {
    return undefined;
  }
  const parsed = typeof raw === 'number' ? raw : Number(String(raw).trim());
  return Number.isFinite(parsed) ? parsed : undefined;
}

/** 白名单外的键需同时显示值，只给键名时管理员无法判断该项是否为所需配置。 */
function previewOf(raw: unknown): string {
  const text = typeof raw === 'string' ? raw : (JSON.stringify(raw) ?? 'undefined');
  return text.length > 90 ? `${text.slice(0, 90)}…` : text;
}

/**
 * 同步方向下拉：候选按当前所选类型的连接器能力过滤。
 *
 * <p>不过滤的代价不是「多几个选项」，而是一次必然的保存失败：
 * {@code IdentitySourceService.resolveDirection} 对 OUTBOUND / BIDIRECTIONAL 要求
 * {@code capabilities().push()}。管理员选了双向、把整张表单填完，点击保存才收到一条 400。</p>
 *
 * <p>能力清单只能从 {@code GET /types} 拿，而 CrudPage 的 {@code options} 在构建表单时就固定了，
 * 无法跟随类型下拉变化 —— 所以走 {@code field.component} + {@code Form.useWatch}，
 * 与上面的 {@link ConfigField} 同一路子。</p>
 */
function DirectionField({
  sourceTypes,
  value,
  onChange,
}: {
  sourceTypes: SourceTypeMeta[];
  value?: string;
  onChange?: (next: string) => void;
}) {
  const form = Form.useFormInstance();
  const selected = Form.useWatch('type', form);
  const meta = sourceTypes.find((item) => item.type === String(selected ?? '').toUpperCase());
  const pushCapable = meta?.capabilities?.push === true;
  // 还没选类型时不按能力裁剪：那时无法判断，裁成只剩入站会让管理员以为双向这个功能不存在
  const allowed = !meta || pushCapable
    ? DIRECTION_OPTIONS
    : DIRECTION_OPTIONS.filter((option) => option.value === 'INBOUND');
  const current = typeof value === 'string' ? value : '';
  /**
   * 已存成 OUTBOUND/BIDIRECTIONAL 的行换了类型之后，值仍在而候选项已不存在。
   * antd 的 Select 会把没有对应 option 的值原样显示成裸枚举，看不出哪里不对，
   * 所以补一行写明原因的候选：它保存时确实会被拒绝，但管理员至少知道要改哪一项。
   */
  const options =
    current === '' || allowed.some((option) => option.value === current)
      ? allowed
      : [
          ...allowed,
          { label: `${DIRECTION_TEXT[current] ?? current}（当前类型不支持，保存会被拒绝）`, value: current },
        ];

  return (
    <div>
      <Select
        style={{ width: '100%' }}
        options={options}
        value={current === '' ? undefined : current}
        placeholder="选择同步方向"
        onChange={(next) => onChange?.(String(next))}
      />
      <Hint>
        {!meta
          ? '先选择身份源类型，这里会按该类型连接器声明的能力过滤可选方向。'
          : pushCapable
            ? '该连接器声明了 push（反向推送）能力，三个方向都可用；双向是先拉后推，一次触发产生入站与出站两条同步任务。'
            : `${meta.type} 连接器没有声明 push（反向推送）能力，只能入站拉取。`}
      </Hint>
    </div>
  );
}

/**
 * 解析 dataTypes 表单值。新增走数组，存量行后端若按 CSV 回也能认；两者都不是时当没勾（全跑）。
 */
function selectedDataTypesOf(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.map((item) => String(item).trim().toUpperCase()).filter((item) => item !== '');
  }
  if (typeof value === 'string') {
    return value.split(',').map((item) => item.trim().toUpperCase()).filter((item) => item !== '');
  }
  return [];
}

/**
 * 该类型能否覆盖全部已勾选的数据分类。
 *
 * <p>没勾（空集合 = 不按分类过滤、沿用连接器能力全跑）时任何已注册类型都算可用，否则
 * 刚打开表单、还没勾分类时所有类型都会被禁选。只看类型层的 {@code supported}，不看具体配置——
 * 与后端保存期那次按配置收窄的硬拒是两个阶段。</p>
 */
function typeSupportsDataTypes(meta: SourceTypeMeta, selected: string[]): boolean {
  if (!meta.available) {
    return false;
  }
  if (selected.length === 0) {
    return true;
  }
  return selected.every((category) =>
    (meta.dataTypes ?? []).some((item) => item.type === category && item.supported),
  );
}

/**
 * 类型下拉：在“连接器未注册就置灰”的既有规则上，再叠加“与已勾选数据分类冲突时禁选”。
 *
 * <p>这是与 {@link DataTypeField} 双向联动的那一半：选了只有 DATABASE 支持的分类（如角色），
 * LDAP 之类的类型就得禁选，否则填完整张表单后才在保存时收到一条 400。</p>
 */
function TypeField({
  sourceTypes,
  value,
  onChange,
}: {
  sourceTypes: SourceTypeMeta[];
  value?: string;
  onChange?: (next: string) => void;
}) {
  const form = Form.useFormInstance();
  const selected = selectedDataTypesOf(Form.useWatch('dataTypes', form));
  const current = typeof value === 'string' ? value : '';
  const options = sourceTypes.map((item) => {
    const supportsSelected = typeSupportsDataTypes(item, selected);
    let label = item.type;
    if (!item.available) {
      label = `${label}（连接器未注册）`;
    } else if (!supportsSelected) {
      label = `${label}（不支持已勾选的数据分类）`;
    }
    return { label, value: item.type, disabled: !item.available || !supportsSelected };
  });
  const currentMeta = sourceTypes.find((item) => item.type === current.toUpperCase());
  const currentBroken = current !== '' && currentMeta !== undefined && !typeSupportsDataTypes(currentMeta, selected);
  return (
    <div>
      <Select
        style={{ width: '100%' }}
        options={options}
        value={current === '' ? undefined : current}
        placeholder="选择身份源类型"
        onChange={(next) => onChange?.(String(next))}
      />
      <Hint>
        清单来自后端连接器契约；换类型会按目标类型的契约重新校验连接配置。
        {currentBroken
          ? '当前类型与已勾选的数据分类冲突，保存会被后端拒绝：要么换个类型，要么去掉这一类不支持的分类。'
          : selected.length > 0
            ? '已按勾选项禁选不支持对应数据分类的类型。'
            : '未勾选数据分类时默认全部可同步，所以不按分类禁选类型。'}
      </Hint>
    </div>
  );
}

/**
 * 数据分类多选：勾哪些就只同步哪些，并按勾选展开每一类的配置说明。
 *
 * <p>候选与“能不能选”全部来自后端下发的 {@code meta.dataTypes}（supported/reason），
 * 页面不另列一份枚举。本类型的 {@code supported=false} 选项直接禁选并显示 reason，与 {@link TypeField}
 * 双向联动；万一存量行已勾了一个换类型后变得不支持的分类，仍保留它（否则值无处可显）并标明保存会被拒。</p>
 *
 * <p>空 = 不按分类过滤、沿用连接器能力全跑（{@code data_types} 为 NULL 的存量语义），所以默认不预勾。</p>
 */
function DataTypeField({
  sourceTypes,
  value,
  onChange,
}: {
  sourceTypes: SourceTypeMeta[];
  value?: unknown;
  onChange?: (next: string[]) => void;
}) {
  const form = Form.useFormInstance();
  const typeSel = String(Form.useWatch('type', form) ?? '').toUpperCase();
  const meta = sourceTypes.find((item) => item.type === typeSel);
  const specs = meta?.dataTypes ?? [];
  const selected = selectedDataTypesOf(value);
  const options = specs.map((spec) => ({
    label: spec.supported ? spec.label : `${spec.label}（${spec.reason ?? '本类型不支持'}）`,
    value: spec.type,
    disabled: !spec.supported,
  }));
  // 存量行勾了、但当前类型不识别的分类：补一个带说明的选项，否则值无处回显
  const unknown = selected.filter((category) => !specs.some((spec) => spec.type === category));
  const merged = [
    ...options,
    ...unknown.map((category) => ({ label: `${category}（当前类型不支持，保存会被拒绝）`, value: category, disabled: true })),
  ];
  const checked = specs.filter((spec) => selected.includes(spec.type));
  return (
    <div>
      <Select
        mode="multiple"
        style={{ width: '100%' }}
        allowClear
        disabled={!meta}
        options={merged}
        value={selected}
        placeholder="留空 = 不按分类过滤，按连接器能力全部同步"
        onChange={(next) => onChange?.((next ?? []).map((item) => String(item)))}
      />
      <Hint>
        {!meta
          ? '先选择身份源类型，这里会列出六类数据在本类型下能不能同步。'
          : '勾选哪些分类就只同步哪些；本类型同步不了的已禁选。留空表示不按分类过滤，沿用连接器能力全部同步（存量身份源即此语义）。'}
      </Hint>
      {checked.map((spec) => (
        <div key={spec.type} style={{ marginTop: 6, padding: '8px 10px', borderTop: SECTION_LINE }}>
          <div style={{ fontSize: 13 }}>
            {spec.label}
            {spec.supported ? '' : '（本类型不支持，保存会被拒绝）'}
          </div>
          <Hint>{spec.description}</Hint>
        </div>
      ))}
    </div>
  );
}

/**
 * 反向推送开关：类型不支持推送时锁在关。
 *
 * <p>已经打开的开关必须还能关掉。存量行的类型被改成不支持推送的连接器时，
 * 若把开关一并禁用，这个状态就再也保存不掉了 —— {@code reversePushEnabled} 为真会触发
 * {@code validatePushConfig}，而那里对 {@code !capabilities().push()} 是整单拒绝，
 * 于是「改个名字」都变成 400，只能进库改数据。</p>
 */
function ReversePushSwitch({
  sourceTypes,
  checked,
  onChange,
}: {
  sourceTypes: SourceTypeMeta[];
  checked?: boolean;
  onChange?: (next: boolean) => void;
}) {
  const form = Form.useFormInstance();
  const selected = Form.useWatch('type', form);
  const meta = sourceTypes.find((item) => item.type === String(selected ?? '').toUpperCase());
  const pushCapable = meta?.capabilities?.push === true;
  const on = checked === true;
  const hint = !meta
    ? '先选择身份源类型，只有声明了 push 能力的连接器才能开启。'
    : pushCapable
      ? '开启后按下面的推送配置把 IAM 侧变更写回该源系统，保存时会一并校验推送目标。'
      : `${meta.type} 连接器没有 push 能力，无法开启${on ? '；请先关掉它再保存，否则后端会整单拒绝' : ''}。`;
  return (
    <div>
      <Switch checked={on} disabled={!pushCapable && !on} onChange={(next) => onChange?.(next)} />
      <Hint>{hint}</Hint>
    </div>
  );
}

function PushRow({ label, help, children }: { label: string; help: ReactNode; children: ReactNode }) {
  return (
    <div
      style={{
        display: 'grid',
        gridTemplateColumns: '168px 1fr',
        gap: 12,
        alignItems: 'start',
        padding: '10px 0',
        borderTop: SECTION_LINE,
      }}
    >
      <div>
        <div style={{ fontSize: 13 }}>{label}</div>
        <Hint>{help}</Hint>
      </div>
      <div>{children}</div>
    </div>
  );
}

/**
 * 推送侧的整数键。存了非整数或超范围的值时把原因写在框下面，而不是显示成空：
 * 显示成空等于告诉管理员「没配过、走默认」，而实际保存时后端会整单拒绝。
 */
function PushNumber({
  raw,
  max,
  placeholder,
  disabled,
  onChange,
}: {
  raw: unknown;
  max: number;
  placeholder: string;
  disabled?: boolean;
  onChange: (next: number | null) => void;
}) {
  const parsed = pushNumberOf(raw);
  const empty = raw === null || raw === undefined || String(raw).trim() === '';
  const broken = !empty && parsed === undefined;
  const outOfRange = parsed !== undefined && (parsed < 1 || parsed > max);
  return (
    <div>
      <InputNumber
        style={{ width: '100%' }}
        min={1}
        max={max}
        disabled={disabled}
        placeholder={placeholder}
        value={parsed}
        onChange={(next) => onChange(next)}
      />
      {broken ? <Hint>当前值「{previewOf(raw)}」不是整数，保存时后端会拒绝；改成整数或清空走默认值。</Hint> : null}
      {!broken && outOfRange ? <Hint>必须在 1 到 {max} 之间，超出范围保存时会被拒绝。</Hint> : null}
    </div>
  );
}

/** 块里已经映射了哪些 IAM 字段；columnMapping 还是文本时按解析结果算，解析不出来就是空。 */
function mappedFieldsOf(value: Record<string, unknown>): string[] {
  const mapping = recordValueOf(pushValueOf(value, 'columnMapping'));
  return mapping === null ? [] : Object.keys(mapping);
}

/**
 * 后端 {@code ObjectSyncConfig.requireInboundKeys} 的同一份检查，提前到填写期。
 *
 * <p>检查依据（哪几组、组内哪几个名字）取自 {@code meta.objectTypes[].inboundKeys}，
 * 即闸门自身读取的同一份，不是在此另行复制。</p>
 *
 * <p>需提前提示是因为漏配后果严重：连接器对缺定位字段的行是<b>跳过</b>而不是失败，
 * 因此同步日志全部成功、计数全为 0，管理员无法看出映射缺少一列。后端保存期已拦截，
 * 这里再拦一次是为了在修改配置的同一屏显示缺失的组，而不是提交后返回一条 400。</p>
 */
function missingInboundKeysOf(spec: ObjectSyncTypeMeta, value: Record<string, unknown>): string[] {
  const mapped = mappedFieldsOf(value);
  return spec.inboundKeys
    .filter((group) => !group.some((field) => mapped.includes(field)))
    .map((group) => (group.length === 1 ? group[0] : `${group.join(' 或 ')}（至少一个）`));
}

/**
 * 一类对象的统一同步配置块：收起时只占一行（对象类型 + 块键 + 入站/出站状态 + 目标表名），
 * 展开后是表名、主键列、列映射、入站读取语句，用户那一类再多两个状态值。
 *
 * <p>六块各四到六个字段，全展开会把上面的连接配置挤出视野，所以默认收起；
 * 块键已经存在的（含配了一半的和值写坏的）默认展开 —— 「这样保存会被拒绝」的提示收起后就看不到。</p>
 *
 * <p>块键本身就是开关：整块删掉 = 这一类既不入站也不出站，不再另立一个「启用」勾选框与它冲突。
 * 字段全清空时块键从配置里整个消失，不留 {@code {}} —— 后端把空块读成「这一类不同步」，
 * 与块不存在等价，但界面上块仍存在、加密列中也存着一份空对象，管理员看不出它是否生效。</p>
 */
function ObjectSyncBlock({
  spec,
  raw,
  disabled,
  onChange,
}: {
  spec: ObjectSyncTypeMeta;
  /** 块在 config.objects 里的原值：undefined / null = 没配过；对象 = 可编辑；其它 = 存量写坏了。 */
  raw: unknown;
  disabled: boolean;
  /** null = 把整个块从配置里删掉。 */
  onChange: (next: Record<string, unknown> | null) => void;
}) {
  const block = recordValueOf(raw);
  const broken = raw !== undefined && raw !== null && block === null;
  const present = raw !== undefined && raw !== null;
  const value = block ?? {};
  const table = pushTextOf(value, 'table');
  const sourceQuery = pushTextOf(value, 'sourceQuery');
  const writable = table.trim() !== '';
  const readable = writable || sourceQuery.trim() !== '';
  const [open, setOpen] = useState(present);
  const keyRaw = pushValueOf(value, 'primaryKeyColumn');
  const keyColumns = keyColumnsOf(keyRaw);
  const fields = blockFieldsOf(spec.objectType);
  const extras = Object.keys(value).filter((key) => !fields.includes(key.toLowerCase()));
  const placeholders = placeholdersOf(spec.objectType);
  const usage = usageOf(spec.objectType);
  const missingInbound = !broken && readable ? missingInboundKeysOf(spec, value) : [];
  const status = broken
    ? `存量值不是对象（当前是 ${previewOf(raw)}），面板表示不了，保存时原样保留`
    : writable
      ? `已配置 · 目标表 ${table.trim()} · 入站读取 + 出站推送`
      : readable
        ? '仅入站读取（没有表名，出站不推这一类）'
        : present
          ? '块已存在但既没有表名也没有读取语句，等价于这一类不同步'
          : '未配置 · 这一类既不入站也不出站';
  const keyWarning = writable && !broken ? keyWarningOf(spec.label, spec.relation, keyColumns.length) : '';

  /** 空值一律删键（withPushValue 的口径），删光了就把整块交回 null。 */
  const apply = (field: string, next: unknown) => {
    const draft = withPushValue(value, field, next);
    onChange(Object.keys(draft).length === 0 ? null : draft);
  };
  const applyKeyColumns = (next: string[]) => {
    const columns = (next ?? [])
      .map((item) => item.trim())
      .filter((item) => item !== '')
      .filter((item, index, all) => all.indexOf(item) === index);
    apply('primaryKeyColumn', columns.length === 0 ? null : columns);
  };

  return (
    <div>
      <div
        style={{
          display: 'flex',
          gap: 8,
          alignItems: 'baseline',
          padding: '8px 0',
          borderTop: SECTION_LINE,
        }}
      >
        <Button size="small" type="text" onClick={() => setOpen(!open)}>
          {open ? '收起' : '展开'}
        </Button>
        <span style={{ fontSize: 13 }}>{spec.label}</span>
        <span className="nx-mono" style={{ fontSize: 12, color: 'var(--nx-muted)' }}>
          {spec.objectType}
        </span>
        <Hint style={{ flex: 1, minWidth: 0 }}>{status}</Hint>
      </div>
      {open ? (
        <div style={{ paddingLeft: 10 }}>
          {broken ? (
            <div style={{ padding: '10px 0', borderTop: SECTION_LINE }}>
              <Hint>
                这个块的值不是 JSON 对象，面板无法结构化编辑，也不会自动改动它；
                要改用面板编辑，请先删除再重填。
              </Hint>
              <Button size="small" danger style={{ marginTop: 6 }} disabled={disabled} onClick={() => onChange(null)}>
                删除这个块
              </Button>
            </div>
          ) : (
            <>
              <PushRow
                label="目标表名 table"
                help="SQL 标识符：只允许字母、数字、下划线且不以数字开头，不接受空格、点号、分号与引号。填了表名即可入站读取（按列映射自动生成 SELECT）与出站推送（UPSERT），且必须填主键列，否则保存被拒绝。只入站读取不写回客户库时留空表名、改填下面的 sourceQuery。平台不校验表是否存在、也不建唯一约束；推送时会核对映射里的每个目标列都在这张表上，缺列会让本次任务以具名错误失败。"
              >
                <Input
                  className="nx-mono"
                  disabled={disabled}
                  placeholder={placeholders.table}
                  value={table}
                  onChange={(event) => apply('table', event.target.value)}
                />
              </PushRow>
              <PushRow
                label={spec.relation ? '主键列 primaryKeyColumn（两列）' : '主键列 primaryKeyColumn'}
                help={
                  spec.relation
                    ? '关系行没有单一自然键，需填两个键列（两端各一个），存成字符串数组，例如 ["role_id","perm_id"]。两列都必须出现在列映射里，且目标表上要有覆盖这两列的唯一约束——没有唯一约束时每次同步都会插入重复行。PostgreSQL 的 ON CONFLICT 只识别这两列；MySQL 由任意唯一键冲突触发，这两列只用于「键值为空的行整条跳过」。'
                    : 'UPSERT 靠它定位目标行，必须同时出现在列映射里，且目标表上要有含它的唯一约束——没有唯一约束时每次同步都会插入重复行。MySQL 的 ON DUPLICATE KEY UPDATE 由任意唯一键冲突触发，PostgreSQL 的 ON CONFLICT 只识别该列。表名留空时不需要填（只入站读取不需要冲突目标）。'
                }
              >
                {spec.relation ? (
                  <Select
                    mode="tags"
                    style={{ width: '100%' }}
                    disabled={disabled || !writable}
                    value={keyColumns}
                    placeholder={placeholders.key}
                    tokenSeparators={[',', '，', '\n']}
                    // 候选项就是管理员自己输入的远端列名，没有预置清单可挑，箭头与空态只会让人以为漏了什么
                    suffix={null}
                    notFoundContent={null}
                    onChange={(next: string[]) => applyKeyColumns(next)}
                  />
                ) : (
                  <Input
                    className="nx-mono"
                    disabled={disabled || !writable}
                    placeholder={placeholders.key}
                    value={typeof keyRaw === 'string' ? keyRaw : keyColumns.join(', ')}
                    onChange={(event) => apply('primaryKeyColumn', event.target.value)}
                  />
                )}
                {keyWarning === '' ? null : <Hint>{keyWarning}</Hint>}
              </PushRow>
              <PushRow
                label="列映射 columnMapping"
                help="IAM 字段 → 目标列，入站与出站共用，只配一次。IAM 侧只能从下拉选，候选是后端为这一类对象单独给出的词表，与其它块不通用，不在候选中的名称在保存时被拒绝。目标列同样是 SQL 标识符，规则与表名一致；两个 IAM 字段不能指向同一目标列，否则入站还原时两列会争同一个字段。出站时除键列外至少还要映射一个业务列，否则冲突时没有字段可更新；键列为空的行整条跳过，不会插入新行。"
              >
                {usage === undefined ? (
                  <Hint>
                    后端类型清单里有 {spec.objectType}，但控制台没有对应的 IAM 字段词表：
                    请在下面的 JSON 文本域里手写 columnMapping，
                    可用字段名以后端连接器契约为准。
                  </Hint>
                ) : (
                  <AttributeMapEditor
                    usage={usage}
                    iamSide="key"
                    keyLabel="IAM 字段"
                    valueLabel="目标列名"
                    valuePlaceholder={placeholders.column}
                    disabled={disabled}
                    value={mappingTextOf(pushValueOf(value, 'columnMapping'))}
                    onChange={(next) => apply('columnMapping', next)}
                  />
                )}
                {spec.inboundOnlyFields.length > 0 ? (
                  <Hint>
                    {spec.inboundOnlyFields.join('、')} 只用于入站：出站会剔掉它们，
                    不写回目标列。
                  </Hint>
                ) : null}
                {missingInbound.length === 0 ? null : (
                  <Hint>
                    入站定位字段尚未配齐：缺 {missingInbound.join('；')}。连接器依靠它们把源行对应到
                    IAM 对象，缺字段时该类每一行都会被跳过，保存时后端也会整单拒绝。
                  </Hint>
                )}
              </PushRow>
              <PushRow
                label="入站读取语句 sourceQuery"
                help="可选。留空时入站按「SELECT <列映射里的目标列> FROM <表名>」自动生成。填写后按该语句读取，因此只允许单条 SELECT / WITH 语句、不允许分号（语句会原样发到客户方数据库执行）。只填这一项并留空表名 = 只入站读取、不出站推送（出站需要表名与主键列才能拼 UPSERT）。语句里不要写 ?：增量水位由 incrementalColumn 给出，系统会自动包一层 WHERE。"
              >
                <Input.TextArea
                  rows={3}
                  className="nx-mono"
                  disabled={disabled}
                  placeholder="留空 = 按表名与列映射自动生成"
                  value={sourceQuery}
                  onChange={(event) => apply('sourceQuery', event.target.value)}
                />
              </PushRow>
              {spec.objectType === 'USER' ? (
                <>
                  <PushRow
                    label="启用状态值 statusValueActive"
                    help="IAM 侧账号有效时写进状态列的值；留空用后端默认 ACTIVE。只有用户这一类有状态值映射，另外五类写出的是 IAM 的原值。"
                  >
                    <Input
                      className="nx-mono"
                      disabled={disabled || !writable}
                      placeholder="留空 = ACTIVE"
                      value={pushTextOf(value, 'statusValueActive')}
                      onChange={(event) => apply('statusValueActive', event.target.value)}
                    />
                  </PushRow>
                  <PushRow
                    label="停用状态值 statusValueDisabled"
                    help="IAM 侧账号停用、离职或锁定时写入的值；留空用默认 SUSPENDED。IAM 侧删除用户不会删目标行，只会写成这个值 —— 在客户方的权威库里删行不可逆，DATABASE 连接器不支持远端删除。"
                  >
                    <Input
                      className="nx-mono"
                      disabled={disabled || !writable}
                      placeholder="留空 = SUSPENDED"
                      value={pushTextOf(value, 'statusValueDisabled')}
                      onChange={(event) => apply('statusValueDisabled', event.target.value)}
                    />
                  </PushRow>
                </>
              ) : null}
              {extras.length > 0 ? (
                <div style={{ padding: '10px 0', borderTop: SECTION_LINE }}>
                  <Hint>这个块里还有面板表示不了的键，保存时原样保留，不自动删除：</Hint>
                  <ul style={{ margin: '4px 0 0', paddingLeft: 18 }} className="nx-mono">
                    {extras.map((key) => (
                      <li key={key} style={{ fontSize: 12, wordBreak: 'break-all' }}>
                        {key}: {previewOf(value[key])}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
              {present ? (
                <div style={{ padding: '10px 0', borderTop: SECTION_LINE }}>
                  <Button size="small" danger disabled={disabled} onClick={() => onChange(null)}>
                    删除这一块（{spec.label}既不入站也不出站）
                  </Button>
                </div>
              ) : null}
            </>
          )}
        </div>
      ) : null}
    </div>
  );
}

/**
 * 六类对象的统一同步配置：{@code config.objects.<类型>}，一块一个对象类型。
 *
 * <p>这就是「同一份映射只配一遍」那个优化的落点：表名、主键列、列映射三个字段入站与出站共用，
 * 不再是拉取配一份 {@code columnMapping}、推送再配一份 {@code reversePushConfig.columnMapping}。
 * 两份映射必然漂移，而漂移的表现是「拉进来的字段」与「推回去的字段」不是同一套列。</p>
 *
 * <p>块清单、关系类标记与入站定位字段全部来自 {@code meta.objectTypes}（后端
 * {@code SourceTypeVO}，源头是 {@code ObjectSyncConfig}）。这里只补界面上要用的 usage 与
 * placeholder，所以后端加一类对象时界面不会漏掉它。</p>
 */
function ObjectsField({
  meta,
  config,
  selectedDataTypes,
  onChange,
}: {
  meta: SourceTypeMeta;
  /** 连接配置解析出来的对象；null 表示文本域里正写着半截 JSON。 */
  config: Record<string, unknown> | null;
  /** 已勾选的数据分类；空数组 = 不按分类过滤，六块全展示。 */
  selectedDataTypes: string[];
  onChange?: (next: string) => void;
}) {
  const objectsRaw = config === null ? undefined : pushValueOf(config, 'objects');
  const blocks = recordValueOf(objectsRaw);
  const objectsBroken = objectsRaw !== undefined && objectsRaw !== null && blocks === null;

  /** 块存在（且不是空块）就意味着这一类由统一配置接管，历史键一律被忽略。 */
  const blockConfigured = (objectType: string): boolean => {
    const block = recordValueOf(blocks === null ? undefined : pushValueOf(blocks, objectType));
    if (block === null) {
      return false;
    }
    return pushTextOf(block, 'table').trim() !== '' || pushTextOf(block, 'sourceQuery').trim() !== '';
  };

  const applyBlock = (objectType: string, next: Record<string, unknown> | null) => {
    if (config === null || blocks === null) {
      return;
    }
    const draft = withPushValue(blocks, objectType, next);
    const nextConfig = withPushValue(config, 'objects', Object.keys(draft).length === 0 ? null : draft);
    onChange?.(JSON.stringify(nextConfig, null, 2));
  };

  /**
   * 仍在配置里的历史读取键。逐个点名，是因为连接器对两处都配了的情况是「统一块优先、
   * 历史键静默失效」（只在日志里留一条 INFO）：界面上两份都好好地显示着，
   * 管理员修改的却正好是不生效的那一份配置。
   */
  const legacyHits = LEGACY_READ_KEYS.flatMap((entry) =>
    entry.keys
      .filter((key) => config !== null && pushValueOf(config, key) !== undefined)
      .map((key) => ({ key, objectType: entry.objectType })),
  );

  return (
    <div>
      {config === null ? (
        <Hint>连接配置目前不是合法的 JSON 对象，先把上面的 JSON 改对，这里才能编辑对象同步配置。</Hint>
      ) : objectsBroken ? (
        <>
          <Hint>
            config.objects 的值不是 JSON 对象（当前是 {previewOf(objectsRaw)}），面板无法结构化编辑，
            也不会自动修改；如需改用面板编辑，先在上面的 JSON 里把这个键删掉。
          </Hint>
        </>
      ) : (
        <>
          <Hint>
            六类对象各一块，入站与出站共用同一份「表名 + 主键列 + 列映射」，配一次就够。
            块在不在就是开关：整块删掉 = 这一类既不入站也不出站，没有单独的启用勾选框。
            填了表名就两个方向都通（出站是 UPSERT，有则更新、无则插入，任何一类都不会删除目标库里的行）；
            只填 sourceQuery 而不填表名，就是只入站读取。每一类要写回的目标表都必须有与「主键列」
            对应的唯一约束，否则每次同步都会插入重复行；关系类要填两个键列（两端各一个），其余类只填一个。
            IAM 字段候选按对象类型各有一份词表，互不通用。
          </Hint>
          {(selectedDataTypes.length === 0
            ? meta.objectTypes
            : meta.objectTypes.filter((spec) => selectedDataTypes.includes(spec.objectType))
          ).map((spec) => (
            <ObjectSyncBlock
              key={spec.objectType}
              spec={spec}
              raw={blocks === null ? undefined : pushValueOf(blocks, spec.objectType)}
              disabled={false}
              onChange={(next) => applyBlock(spec.objectType, next)}
            />
          ))}
          {legacyHits.length === 0 ? null : (
            <div style={{ padding: '10px 0', borderTop: SECTION_LINE }}>
              <Hint>
                配置中仍保留被统一块取代的历史键。连接器一律统一块优先，历史键只在对应块未配置时兜底：
              </Hint>
              <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
                {legacyHits.map((hit) => (
                  <li key={hit.key} style={{ fontSize: 12, wordBreak: 'break-all' }}>
                    <span className="nx-mono">{hit.key}</span>：
                    {blockConfigured(hit.objectType)
                      ? `objects.${hit.objectType} 已配置，该键不生效（修改不会产生任何变化），建议删除`
                      : `objects.${hit.objectType} 未配置，当前由它生效`}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
    </div>
  );
}

/**
 * 反向推送配置：结构化面板替代裸 JSON 文本框。
 *
 * <p>这些键都不是可随意填写的 JSON：{@code scope / batchSize / maxUsers / maxObjects} 由
 * {@code OutboundUserSelector}、{@code OutboundObjectAssembler} 与 {@code SyncEngine.runOutbound} 读取。
 * 裸文本框把拼错的代价推迟到运行时，而写侧的取值最终会成为 SQL 的一部分，
 * 其后果不是报错，而是向客户方数据库写入错误数据。</p>
 *
 * <p>白名单取自 {@code GET /types} 的 {@code pushKeys}，与后端
 * {@code SourceConfigValidator.validatePushConfig} 是同一份契约。白名单外的键逐项列出并提供
 * 删除入口，绝不静默丢弃：该配置可能是为尚未上线的连接器编写的，代为删除即丢弃他人的工作成果。</p>
 *
 * <p><b>这里没有「哪几类对象推到哪张表」</b>：该部分全在连接配置的 {@code config.objects}
 * （见 {@link ObjectsField}），六类对象各一块，入站与出站共用同一份表名 + 主键列 + 列映射，
 * 只配置一次。DATABASE 的五个平铺用户推送键已删除：它们与 {@code objects.USER}
 * 描述同一个目标，而 {@code statusValueActive / statusValueDisabled} 在块提供表名之后会被
 * 静默忽略（{@code DatabasePushPlan.from} 只读块中的值），属于修改后不生效的配置。
 * 存量配置仍携带它们时，这里逐项指出其应迁移到的位置。</p>
 */
function ReversePushField({
  sourceTypes,
  value,
  onChange,
}: {
  sourceTypes: SourceTypeMeta[];
  value?: string;
  onChange?: (next: string) => void;
}) {
  const form = Form.useFormInstance();
  const selected = Form.useWatch('type', form);
  const meta = sourceTypes.find((item) => item.type === String(selected ?? '').toUpperCase());
  const pushCapable = meta?.capabilities?.push === true;
  const isDatabase = meta?.type === 'DATABASE';
  const disabled = !pushCapable;
  const config = configObjectOf(value);

  if (config === null) {
    // 存量配置是数组或标量时结构化面板无法编辑。原样只读显示，不做任何修改：
    // 在此自动清空等于替管理员丢弃一份可能仍需使用的配置
    return (
      <div>
        <Hint>
          存量反向推送配置不是 JSON 对象，结构化面板无法编辑。下方原样只读显示、不会改动；
          如需改用面板编辑，请先清空再重填（清空会丢失现有内容）。
        </Hint>
        <Input.TextArea rows={4} className="nx-mono" readOnly value={value ?? ''} style={{ marginTop: 6 }} />
        <Button size="small" style={{ marginTop: 6 }} disabled={disabled} onClick={() => onChange?.('')}>
          清空重填
        </Button>
      </div>
    );
  }

  /** 空对象发空串而不是 "{}"：CrudPage 的 toPayload 会把它变成 null，transform 再把这个键删掉。 */
  const emit = (next: Record<string, unknown>) => {
    const canonical = objectifyColumnMapping(next);
    onChange?.(Object.keys(canonical).length === 0 ? '' : JSON.stringify(canonical, null, 2));
  };
  const apply = (key: string, next: unknown) => emit(withPushValue(config, key, next));
  const remove = (key: string) => {
    const draft: Record<string, unknown> = {};
    Object.keys(config).forEach((item) => {
      if (item !== key) {
        draft[item] = config[item];
      }
    });
    emit(draft);
  };

  /**
   * 白名单 = 通用键 + 后端下发的 {@code pushKeys}。
   *
   * <p>不再往里补面板自己渲染的块键：六类对象的推送目标全在连接配置的
   * {@code config.objects}，本面板只剩四个通用键。</p>
   */
  const declaredPushKeys = (meta?.pushKeys ?? []).map((key) => key.toLowerCase());
  const known = [...PUSH_COMMON_KEYS, ...declaredPushKeys].map((key) => key.toLowerCase());
  const extras = Object.keys(config).filter((key) => !known.includes(key.toLowerCase()));

  /** 存量配置里还留着已删除的用户平铺推送键时，点名告诉他这些值该搬到哪去。 */
  const presentLegacyKeys = LEGACY_USER_PUSH_KEYS.filter((key) =>
    Object.keys(config).some((item) => item.toLowerCase() === key),
  );
  const legacyPushKeys = isDatabase ? presentLegacyKeys : [];

  const scope = pushValueOf(config, 'scope');
  const scopeText = typeof scope === 'string' ? scope.trim() : '';
  const scopeOptions =
    scopeText === '' || PUSH_SCOPE_OPTIONS.some((option) => option.value === scopeText)
      ? PUSH_SCOPE_OPTIONS
      : [...PUSH_SCOPE_OPTIONS, { label: `${scopeText}（非法值，保存会被拒绝）`, value: scopeText }];

  const headline = !meta
    ? '先选择身份源类型，这里会按该类型的推送契约列出可填的键。'
    : pushCapable
      ? ''
      : `${meta.type} 连接器没有声明 push 能力，下面的推送目标不会被使用，也不允许编辑。`;

  return (
    <div>
      {headline === '' ? null : <Hint>{headline}</Hint>}
      <PushRow
        label="推送范围 scope"
        help="决定哪些用户会被写回源系统。ORG 要求先设置落地组织，否则保存时后端拒绝。"
      >
        <Select
          allowClear
          style={{ width: '100%' }}
          disabled={disabled}
          options={scopeOptions}
          value={scopeText === '' ? undefined : scopeText}
          placeholder="默认 LINKED：只推本源有绑定记录的用户"
          onChange={(next) => apply('scope', next)}
        />
      </PushRow>
      <PushRow label="每批用户数 batchSize" help="一次装配并下发的用户数，出站推送按批提交。">
        <PushNumber
          raw={pushValueOf(config, 'batchSize')}
          max={PUSH_BATCH_SIZE_MAX}
          placeholder="默认 500"
          disabled={disabled}
          onChange={(next) => apply('batchSize', next)}
        />
      </PushRow>
      <PushRow
        label="单次上限 maxUsers"
        help="一次推送作业最多处理的用户数，超出部分本次跳过、任务标记为已截断，不会静默漏推。"
      >
        <PushNumber
          raw={pushValueOf(config, 'maxUsers')}
          max={PUSH_MAX_USERS_MAX}
          placeholder="默认 50000"
          disabled={disabled}
          onChange={(next) => apply('maxUsers', next)}
        />
      </PushRow>
      <PushRow
        label="单次上限 maxObjects"
        help="每一类对象各自的上限，与 maxUsers 分开算：关系表一个用户可能有多行（属于多个组织、一个角色有多个权限点），共用一个上限会让关系类先被截断。超出部分本次跳过并在同步明细里留一条「已截断」记录，不会静默少推。"
      >
        <PushNumber
          raw={pushValueOf(config, 'maxObjects')}
          max={PUSH_MAX_USERS_MAX}
          placeholder="默认 50000"
          disabled={disabled}
          onChange={(next) => apply('maxObjects', next)}
        />
      </PushRow>
      {legacyPushKeys.length > 0 ? (
        <div style={{ marginTop: 16, paddingTop: 10, borderTop: SECTION_LINE }}>
          <Hint>
            <span className="nx-mono">{legacyPushKeys.join('、')}</span>{' '}
            是统一配置之前的用户推送写法，后端已经不再接受这几个键，保存时会被整单拒绝。
            六类对象（含用户）的表名、主键列、列映射与状态值现在只有一处：
            「连接配置 → 对象同步配置 config.objects」的 USER 那一块，入站与出站共用同一份，只配一次。
            请把值搬过去，再在下面把这几个键删掉。
          </Hint>
        </div>
      ) : null}
      {extras.length > 0 ? (
        <div style={{ marginTop: 12, paddingTop: 10, borderTop: SECTION_LINE }}>
          <Hint>
            以下键不在 {meta?.type ?? '该类型'} 的推送契约里，保存时后端会以「存在无法识别的键」整单拒绝。
            面板不自动删除，这些键可能面向尚未上线的连接器：
          </Hint>
          {extras.map((key) => (
            <div key={key} style={{ display: 'flex', gap: 8, alignItems: 'baseline', marginTop: 6 }}>
              <span
                className="nx-mono"
                style={{ flex: 1, minWidth: 0, fontSize: 12, wordBreak: 'break-all' }}
              >
                {key}: {previewOf(config[key])}
              </span>
              <Button size="small" danger disabled={disabled} onClick={() => remove(key)}>
                删除
              </Button>
            </div>
          ))}
        </div>
      ) : null}
      {meta && pushCapable ? (
        <div style={{ marginTop: 10 }}>
          <Hint>
            该类型支持的推送键：{[...PUSH_COMMON_KEYS, ...(meta.pushKeys ?? [])].join('、')}
            。六类对象各自的表名 / 主键列 / 列映射不在该清单内，它们写在连接配置的 config.objects 下，
            入站与出站共用同一份、只配一次；出站一律是 UPSERT（有则更新、无则插入），
            任何一类都不会删除目标库里的行，把那一块删掉就是不推这一类。
          </Hint>
        </div>
      ) : null}
    </div>
  );
}

/**
 * 落地组织选择器。
 *
 * 组织树无法读取时降级为手填 ID，而不是锁定输入框：表单必须能打开、已有的值必须能修改。
 * 降级不会让脏数据落库：填错的 ID 由后端保存期按本租户口径拦截
 * （{@code IdentitySourceService.checkTargetOrg} → {@code OrgService.requireOrg}）。
 */
function OrgPicker({
  orgTree,
  value,
  onChange,
}: {
  orgTree: OrgTreeSelectNode[];
  value?: number | null;
  onChange?: (next: number | null) => void;
}) {
  const emit = (next: unknown) => onChange?.(next == null || next === '' ? null : Number(next));
  if (orgTree.length === 0) {
    return (
      <div>
        <InputNumber
          style={{ width: '100%' }}
          min={1}
          value={value ?? undefined}
          onChange={emit}
          placeholder="手填组织 ID"
        />
        <Hint>读不到组织树（本租户还没有组织，或当前账号没有 org:read 权限），只能手填 ID；填错会在保存时被拒绝。</Hint>
      </div>
    );
  }
  return (
    <TreeSelect
      style={{ width: '100%' }}
      treeData={orgTree}
      value={value ?? undefined}
      onChange={emit}
      allowClear
      showSearch
      treeNodeFilterProp="title"
      placeholder="选择落地组织"
    />
  );
}

/**
 * 落地应用选择器。留空表示 IAM 平台自身（{@code app_id = 0}），
 * 这也是后端 {@code IdentitySourceService.normalizeTargetAppId} 唯一认可的「平台级」写法。
 */
function AppPicker({
  apps,
  value,
  onChange,
}: {
  apps: AppOption[];
  value?: number | null;
  onChange?: (next: number | null) => void;
}) {
  const emit = (next: unknown) => onChange?.(next == null || next === '' ? null : Number(next));
  if (apps.length === 0) {
    return (
      <div>
        <InputNumber
          style={{ width: '100%' }}
          min={1}
          value={value ?? undefined}
          onChange={emit}
          placeholder="留空 = 平台级；或手填应用 ID"
        />
        <Hint>读不到应用清单（本租户还没有应用，或当前账号没有 app:read 权限），只能手填 ID；填错会在保存时被拒绝。</Hint>
      </div>
    );
  }
  return (
    <Select
      style={{ width: '100%' }}
      showSearch
      optionFilterProp="label"
      allowClear
      value={value ?? undefined}
      onChange={emit}
      options={toAppOptions(apps)}
      placeholder="留空 = IAM 平台自身（app_id = 0）"
    />
  );
}

/**
 * 身份源：从 AD / LDAP / 钉钉 / 飞书 / 企业微信 / SCIM / CSV / 数据库拉人的配置入口。
 *
 * 类型下拉、必填项、支持键、凭据键一律来自 GET /api/v1/identity-sources/types，
 * 后端注册新连接器时界面自动跟上，不存在第二份手写清单。
 */
export default function IdentitySourcesPage() {
  const [sourceTypes, setSourceTypes] = useState<SourceTypeMeta[]>([]);
  const [orgTree, setOrgTree] = useState<OrgTreeSelectNode[]>([]);
  const [apps, setApps] = useState<AppOption[]>([]);
  const [testResult, setTestResult] = useState<ConnectionTest | null>(null);
  const [schedule, setSchedule] = useState<{ name: string; job: ScheduledJob | null } | null>(null);
  const [probeOpen, setProbeOpen] = useState(false);
  const [probeType, setProbeType] = useState<string>();
  const [probeConfig, setProbeConfig] = useState('');
  const [probing, setProbing] = useState(false);

  useEffect(() => {
    get<SourceTypeMeta[]>('/api/v1/identity-sources/types')
      .then((list) => setSourceTypes(list ?? []))
      .catch(() => setSourceTypes([]));
    // 两份清单只服务于选择器与详情里的名字，读不到就降级成手填 ID / 裸 ID，
    // 所以静默失败、不弹全局错误
    get<OrgVO[]>('/api/v1/orgs/tree', undefined, { silent: true })
      .then((nodes) => setOrgTree(toOrgTreeData(nodes)))
      .catch(() => setOrgTree([]));
    loadAppOptions()
      .then(setApps)
      .catch(() => setApps([]));
  }, []);

  const typeOptions = useMemo(
    () =>
      sourceTypes.map((item) => ({
        label: item.available ? item.type : `${item.type}（连接器未注册）`,
        value: item.type,
      })),
    [sourceTypes],
  );

  const probeMeta = sourceTypes.find((item) => item.type === String(probeType ?? '').toUpperCase());

  // 详情里后端只给组织 ID，读不出名字等于逼运维去另一张表比对。
  // 组织树读不到（没有 org:read，或本租户还没有组织）时这里必然查不到，
  // 所以「查不到」只能说「不在已加载的组织树里」，不能替后端断言这一档已被删除。
  // 应用侧的同一段逻辑在 @/api/app 的 describeAppId 里，那里有多个页面共用。
  const orgTitleById = useMemo(() => {
    const map = new Map<number, string>();
    const walk = (nodes: OrgTreeSelectNode[]) => {
      nodes.forEach((node) => {
        map.set(node.value, node.title);
        if (node.children) walk(node.children);
      });
    };
    walk(orgTree);
    return map;
  }, [orgTree]);

  const describeOrg = (id: number) => {
    const title = orgTitleById.get(id);
    if (title) return `${title}（ID ${id}）`;
    return orgTree.length === 0 ? `ID ${id}` : `ID ${id}（不在已加载的组织树里）`;
  };

  const runProbe = async () => {
    if (!probeType) {
      toastError('请先选择身份源类型');
      return;
    }
    let parsedConfig: unknown = null;
    if (probeConfig.trim() !== '') {
      try {
        parsedConfig = JSON.parse(probeConfig);
      } catch {
        toastError('连接配置不是合法的 JSON');
        return;
      }
    }
    setProbing(true);
    try {
      // 真实连一次外部系统，默认 30s 超时对跨网段的 LDAP/AD 偏紧
      const result = await post<ConnectionTest>(
        '/api/v1/identity-sources/test',
        { type: probeType, config: parsedConfig },
        { timeout: 120_000 },
      );
      setProbeOpen(false);
      setTestResult(result);
    } catch {
      // 拦截器已提示；连不上属于正常业务结果，走 success=false 而不是异常
    } finally {
      setProbing(false);
    }
  };

  /**
   * 联动判据：将「表单当前选择」映射为「哪些配置与该选择相关」。
   *
   * <p>只读表单值、不读后端记录：CrudPage 的 visible 在每次输入后重算，判据必须开销低且无副作用。
   * 类型元数据（能力、六类对象的同步契约）仍只有一个来源：GET /types 下发的 sourceTypes，
   * 这里不另行复制类型清单。</p>
   */
  const metaOf = (values: FormValues) =>
    sourceTypes.find((item) => item.type === String(values.type ?? '').toUpperCase());

  /**
   * 该类数据本次是否同步。
   *
   * <p>未勾选数据分类（data_types 为空）在后端表示「不按分类过滤、沿用连接器能力全部执行」，
   * 不能按字面理解为「一类都不执行」：刚打开新增表单时 store 中没有 dataTypes 键，
   * 按字面判定会使所有与分类相关的字段在弹窗打开瞬间全部消失。</p>
   */
  const coversDataType = (values: FormValues, category: string) => {
    const selected = selectedDataTypesOf(values.dataTypes);
    if (selected.length > 0) {
      return selected.includes(category);
    }
    const meta = metaOf(values);
    if (!meta) {
      // 尚未选择类型，无法判断；此时一律不裁剪，否则管理员会误认为这些功能不存在
      return true;
    }
    const spec = (meta.dataTypes ?? []).find((item) => item.type === category);
    // 清单里没有这一类时按「会跑」处理：保留字段优于隐藏实际生效的配置
    return spec ? spec.supported : true;
  };
  const coversAny = (values: FormValues, categories: string[]) =>
    categories.some((category) => coversDataType(values, category));

  /** 用户、组织（含用户组织关系）、角色与权限点：三条互不相关的同步线 */
  const syncsUsers = (values: FormValues) => coversDataType(values, 'USER');
  const syncsOrgs = (values: FormValues) => coversAny(values, ['USER', 'ORG', 'USER_ORG']);
  const syncsAuthz = (values: FormValues) => coversAny(values, ['ROLE', 'PERMISSION', 'ROLE_PERMISSION']);

  /** 方向是否含入站（缺省 INBOUND） */
  const inboundOf = (values: FormValues) =>
    String(values.direction ?? 'INBOUND').toUpperCase() !== 'OUTBOUND';
  /** 连接器是否声明了 push 能力；类型未选时无法判断，调用方按「先不裁剪」处理 */
  const pushCapableOf = (values: FormValues) => metaOf(values)?.capabilities?.push === true;

  /**
   * 反向推送开关是否显示。
   *
   * <p>只按「连接器是否支持推送」判定，不按方向判定。两个原因：</p>
   * <ul>
   *   <li>出站阶段（{@code SyncEngine} 的 L393）在开关未开启时直接报错中止，方向选择出站/双向时必须可见该开关；</li>
   *   <li>已开启的开关必须仍可关闭：类型被换为不支持推送的连接器后，若把开关一并隐藏，
   *       enabled=true 依旧会使后端 {@code validatePushConfig} 整单拒绝，而管理员在界面上看不到该开关，
   *       连修改名称都无法保存，只能进库修改数据。</li>
   * </ul>
   */
  const reversalVisible = (values: FormValues) => {
    if (values.reversePushEnabled === true) {
      return true;
    }
    const meta = metaOf(values);
    // 尚未选择类型：无法判断，不裁剪；选择了没有 push 能力的类型且开关关闭时，该栏才确实无关
    return !meta || meta.capabilities?.push === true;
  };

  const fields: CrudField[] = [
    {
      name: 'code',
      label: '身份源编码',
      required: true,
      readonlyOnEdit: true,
      placeholder: '字母、数字、下划线与中划线',
      tooltip: '租户内唯一，同步任务与明细日志都按它展示，创建后不可修改',
    },
    { name: 'name', label: '身份源名称', required: true },
    {
      name: 'type',
      label: '类型',
      required: true,
      tooltip: '清单来自后端连接器契约；换类型会按目标类型的契约重新校验连接配置',
      component: <TypeField sourceTypes={sourceTypes} />,
    },
    {
      name: 'dataTypes',
      label: '数据分类',
      span: 24,
      // 说明只写与当前选择有关的那一层，不摊开六类的全部说明
      tooltip: (values: FormValues) =>
        metaOf(values)
          ? '勾哪些就只同步哪些，没勾的分类引擎直接跳过。留空 = 不按分类过滤、按连接器能力全部同步（存量身份源即此语义）；与分类相关的配置会随这里的选择出现或隐藏。'
          : '先选择身份源类型，这里会列出六类数据在本类型下能不能同步；勾选后表单只保留与该选择有关的配置。',
      component: <DataTypeField sourceTypes={sourceTypes} />,
    },
    {
      name: 'direction',
      label: '同步方向',
      type: 'select',
      initialValue: 'INBOUND',
      tooltip: (values: FormValues) => {
        const meta = metaOf(values);
        if (!meta) {
          return '先选择类型：只有声明了 push（反向推送）能力的连接器才能选出站与双向。';
        }
        return meta.capabilities?.push === true
          ? '三个方向都可用。双向 = 先拉后推，一次触发产生入站与出站两条同步任务；出站与双向还要求同时打开下面的「反向推送」，否则同步时该阶段会直接报错中止。'
          : `${meta.type} 没有 push 能力，只能入站拉取 —— 所以反向推送相关的配置也不会出现在这张表单里。`;
      },
      // 不给 options：候选由 DirectionField 按当前类型的连接器能力算，
      // 这里再挂一份静态清单就是第二份事实来源，而且它不会被渲染
      component: <DirectionField sourceTypes={sourceTypes} />,
    },
    {
      name: 'config',
      label: '连接配置',
      type: 'json',
      jsonShape: 'object',
      required: true,
      span: 24,
      tooltip: (values: FormValues) => {
        const meta = metaOf(values);
        if (!meta) {
          return 'JSON 对象，键随类型变化；凭据键加密落库并只回显 ******。选好类型后这里会列出该类型的必填项与支持的键。';
        }
        return meta.objectTypes.length > 0
          ? 'JSON 对象，键随类型变化；凭据键加密落库并只回显 ******。'
            + `${meta.type} 支持统一对象配置：六类对象各自的表名、主键列与列映射写在下面「对象同步配置 config.objects」里，入站读取与出站推送共用同一份，只配一次。`
          : 'JSON 对象，键随类型变化；凭据键加密落库并只回显 ******。'
            + `${meta.type} 没有统一对象配置：组织、用户等对象由连接器自己读，不需要在这里配表名与列映射。`;
      },
      component: <ConfigField sourceTypes={sourceTypes} />,
    },
    {
      name: 'fieldMapping',
      label: '字段映射',
      type: 'json',
      jsonShape: 'object',
      span: 24,
      // 映射规则只在入站用户这条处理线上被读取；不拉用户、或只往源侧推时它不影响任何结果
      visible: (values: FormValues) => syncsUsers(values) && inboundOf(values),
      // 这一条直接回答「字段映射到底做什么、和 config.objects 有什么区别」：
      // 只有具备对象配置的类型才存在两者分工，没有对象配置的类型不应显示 columnMapping 部分
      tooltip: (values: FormValues) => {
        const meta = metaOf(values);
        const base =
          '源系统属性名 → IAM 字段名，例如 {"cn":"displayName","mail":"email","telephoneNumber":"mobile"}；'
          + '写反不会报错，只会使整条映射静默落空。表格中读写的是规范的 {"rules":[…]}，'
          + '同时兼容扁平对象、对象规则与顶层数组三种历史写法；留空表示不做映射，'
          + '连接器归一化后的同名字段即可直接对应。IAM 侧只能从下拉中选择：候选外的名字会被 '
          + 'FieldMapper 当作扩展属性键写入 nxi_user.attributes，配置显示为生效，'
          + '直到同步该行用户时才以「未定义的扩展字段」失败。这一层只作用于用户。';
        if ((meta?.objectTypes ?? []).length === 0) {
          return base
            + '当前类型没有对象级配置，这里是用户字段唯一的映射入口：支持 '
            + 'UPPER / LOWER / TRIM / SPLIT / DATE_FORMAT / CONSTANT / TEMPLATE 变换、支持写 attributes.<属性名>，'
            + '也是「哪些字段由映射规则管理」的唯一来源（未列出的字段不会被源侧空值清除）。';
        }
        return base
          + '它与「连接配置 → config.objects.USER 的 columnMapping」分工不同：columnMapping 决定读取用户表的哪些列、'
          + '按哪一列识别账号，属于 SQL 层面的取数；这里是连接器归一化之后再应用的规则层，用于执行 '
          + 'UPPER / LOWER / TRIM / SPLIT / DATE_FORMAT / CONSTANT / TEMPLATE 变换、能写 attributes.<属性名>，'
          + '也是「哪些字段归映射规则管」的唯一来源（没点名的字段不会被源侧空值清掉）。'
          + '两处都映射同一个 IAM 字段时以这里的规则为准；通常留空即可 —— columnMapping 已经把源列对到 IAM 字段了。';
      },
      component: (
        <FieldMappingEditor
          usage={IamFieldUsage.syncTarget}
          sourceLabel="源系统属性名"
          targetLabel="IAM 字段名"
        />
      ),
    },
    {
      name: 'syncMode',
      label: '同步模式',
      type: 'select',
      options: SYNC_MODE_OPTIONS,
      initialValue: 'FULL',
      tooltip:
        'FULL 每轮全量、INCREMENTAL 按水位增量、REALTIME 由源侧回调触发一次增量拉取；'
        + 'REALTIME 不是一种独立的拉取方式，手动与定时触发仍按增量执行（没有水位时退回全量）。'
        + '只有 REALTIME 需要回调验签密钥，选择其它两档时该栏不会显示。',
    },
    {
      name: 'conflictStrategy',
      label: '冲突策略',
      type: 'select',
      options: CONFLICT_OPTIONS,
      initialValue: 'SOURCE_WINS',
      // 只在入站写用户时才会出现「两侧存在同一账号」：出站是读取 IAM 数据推送出去，不涉及覆盖方向
      visible: (values: FormValues) => syncsUsers(values) && inboundOf(values),
      tooltip: '源侧与本地存在同一账号时的生效方：源优先 = 源覆盖本地，IAM 优先 = 保留本地，字段级合并 = 只覆盖下方「合并字段」中列出的字段',
    },
    {
      name: 'mergeFields',
      label: '合并字段',
      span: 24,
      // FIELD_MERGE 之外该清单不参与任何判断，渲染出来会被误认为正在生效
      visible: (values: FormValues) =>
        syncsUsers(values) && inboundOf(values) && values.conflictStrategy === 'FIELD_MERGE',
      tooltip:
        '仅字段级合并策略生效：列出允许被源系统覆盖的 IAM 字段，未勾选的字段在合并时一律保持原值。'
        + 'UserService.updateFromSource 只识别该清单中的名字，清单外的名字永远不会被合并，'
        + '且不报错、不记日志：配置已保存、界面正常显示，而同步完成后无任何变化。'
        + '保存时后端会按同一份清单整单校验，因此这里只提供可选对的字段。',
      component: (
        <IamFieldMultiSelect
          mode="multiple"
          usage={IamFieldUsage.mergeField}
          placeholder="选择允许被源覆盖的 IAM 字段"
        />
      ),
    },
    {
      name: 'cronExpression',
      label: '定时同步 cron',
      placeholder: '0 0 2 * * ?',
      tooltip: 'Spring 6 段式（秒 分 时 日 月 周）；留空表示不定时，只能手动触发',
    },
    {
      name: 'autoCreateUser',
      label: '自动建号',
      type: 'switch',
      initialValue: true,
      // 三条都是入站用户策略：不拉用户、或只往源侧推（OUTBOUND）时它们都不参与任何判断
      visible: (values: FormValues) => syncsUsers(values) && inboundOf(values),
      tooltip: '源侧新用户在 IAM 侧自动创建账号',
    },
    {
      name: 'autoDisableUser',
      label: '自动停用',
      type: 'switch',
      initialValue: true,
      visible: (values: FormValues) => syncsUsers(values) && inboundOf(values),
      tooltip: '源侧消失的用户自动停用',
    },
    {
      name: 'autoDeleteUser',
      label: '自动软删',
      type: 'switch',
      initialValue: false,
      visible: (values: FormValues) => syncsUsers(values) && inboundOf(values),
      tooltip: '源侧消失的用户直接软删，优先于自动停用',
    },
    {
      name: 'targetOrgId',
      label: '落地组织',
      type: 'number',
      // 组织那一类也要落点；开启反向推送后 scope=ORG 也需要它，所以这两种情况都保留
      visible: (values: FormValues) => syncsOrgs(values) || values.reversePushEnabled === true,
      tooltip: (values: FormValues) =>
        syncsOrgs(values)
          ? '用户与组织都挂在这里：源侧没有可解析的上级组织时，组织也落在这一档；出站推送选 scope=ORG 时，推送范围就是这个组织的子树。'
          : '反向推送选 scope=ORG 时必须有值：推送范围就是这个组织的子树；留空则保存会被拒绝。',
      component: <OrgPicker orgTree={orgTree} />,
    },
    {
      name: 'targetAppId',
      label: '落地应用',
      type: 'number',
      // 只对角色 / 权限点 / 角色权限关系有意义，不同步这三类时该栏与用户无关
      visible: syncsAuthz,
      tooltip:
        '角色 / 权限点 / 角色权限关系同步进哪个应用；留空表示 IAM 平台自身（app_id = 0）。'
        + '权限码按应用隔离：落到业务应用的权限码不参与控制台鉴权；反之把业务权限码落到平台级，'
        + '会与控制台内置权限码处于同一个命名空间。'
        + '应用归属只在首次落地时写入，后续同步不会把已有角色迁移到另一个应用。',
      component: <AppPicker apps={apps} />,
    },
    {
      name: 'reversePushEnabled',
      label: '反向推送',
      type: 'switch',
      initialValue: false,
      visible: reversalVisible,
      tooltip: (values: FormValues) =>
        values.reversePushEnabled === true && !pushCapableOf(values)
          ? '当前类型的连接器没有 push 能力，这个开关只能关掉、不能打开；关掉之后才能保存。'
          : '开启后保存时会校验下面的推送目标与范围；只有方向含出站、且连接器声明了 push 能力时才需要打开它。',
      component: <ReversePushSwitch sourceTypes={sourceTypes} />,
    },
    {
      name: 'reversePushConfig',
      label: '反向推送配置',
      type: 'json',
      jsonShape: 'object',
      span: 24,
      // 开关关着时这些推送目标一个都不会被读，渲染出来只会让人以为它在生效
      visible: (values: FormValues) => values.reversePushEnabled === true,
      tooltip: (values: FormValues) => {
        const base =
          '推送范围与批量上限；凭据键同样加密落库。'
          + '通用键只有四个：scope（推哪些用户）/ batchSize（每批几个）/ maxUsers（单次最多几个用户）/ maxObjects（每一类对象各自的上限）。';
        return (metaOf(values)?.objectTypes ?? []).length > 0
          ? base
            + '六类对象各自推到哪张表、映射哪些列不在这里：它们写在「连接配置 → 对象同步配置 config.objects」，入站与出站共用同一份；'
            + '出站一律是 UPSERT，不会删除目标库里的行。'
          : base + '当前类型没有统一对象配置，出站只推用户；具体写回哪些字段由该连接器的推送契约决定。';
      },
      component: <ReversePushField sourceTypes={sourceTypes} />,
    },
    {
      name: 'webhookSecret',
      label: '回调验签密钥',
      type: 'password',
      span: 24,
      placeholder: '留空表示不修改',
      // 全量与增量都是主动拉取，没有源侧回调可验；只有实时模式用得上这个密钥
      visible: (values: FormValues) => String(values.syncMode ?? '').toUpperCase() === 'REALTIME',
      tooltip:
        'REALTIME 模式下源系统回调的验签密钥，明文最长 40 字符；后端只返回「是否已设置」，永不明文回显。留空表示沿用原值。'
        + '接收端：POST /api/v1/sync/callback/{身份源ID}（保存后详情里给出本源的完整地址），匿名可达、不需要登录，'
        + '调用方身份由签名证明；验签通过后触发一次增量拉取，该源已有同步在执行时同样返回 200，源侧无需重试。'
        + '签名约定与本系统出站 webhook 一致：三个必填头 X-NexusIAM-Timestamp（发送时刻的 Unix 毫秒）、'
        + 'X-NexusIAM-Delivery（本次投递唯一 ID，兼作防重放 nonce）、X-NexusIAM-Signature（sha256=<64 位十六进制>）；'
        + '基串 = delivery + "." + timestamp + "." + 请求体原始字节，用这里填的密钥做 HMAC-SHA256。'
        + '时间戳允许 ±5 分钟偏差，同一个 delivery ID 只受理一次；未配密钥、源已停用、不是 REALTIME、'
        + '头部缺失、验签失败、时间戳超窗、重复投递一律返回 401 且文案相同。'
        + '请求体内容不被解析（仅作为「该源已变更，需拉取一次」的信号），因此签名必须覆盖发出的原始字节：'
        + '先反序列化再重新序列化会改变键序与空白，此后签名永久不匹配。',
    },
    { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, initialValue: 'ACTIVE' },
  ];

  const config: CrudConfig<IdentitySourceRow> = {
    title: '身份源',
    description: '从 AD / LDAP / 钉钉 / 飞书 / 企业微信 / SCIM / CSV / 数据库拉取组织与人员的连接配置',
    api: '/api/v1/identity-sources',
    permission: { write: 'idsource:write', delete: 'idsource:delete' },
    createText: '新增身份源',
    columns: [
      { title: '编码', dataIndex: 'code', width: 150, mono: true },
      { title: '名称', dataIndex: 'name', width: 170 },
      { title: '类型', dataIndex: 'type', width: 100 },
      {
        title: '方向',
        dataIndex: 'direction',
        width: 130,
        render: (value) => DIRECTION_TEXT[String(value)] ?? String(value ?? '-'),
      },
      { title: '同步模式', dataIndex: 'syncMode', width: 110 },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      {
        title: '上次结果',
        dataIndex: 'lastSyncStatus',
        width: 100,
        render: (value) => <StatusTag value={value == null ? null : String(value)} map={SYNC_STATUS_MAP} />,
      },
      { title: '上次同步', dataIndex: 'lastSyncAt', width: 170, time: true },
      { title: '下次定时', dataIndex: 'nextRunAt', width: 170, time: true },
      { title: 'cron', dataIndex: 'cronExpression', width: 130, mono: true },
      {
        title: '运行态',
        dataIndex: 'syncing',
        width: 90,
        render: (value) => (value === true ? <StatusTag value="RUNNING" /> : <Hint>空闲</Hint>),
      },
    ],
    filters: [
      { name: 'type', label: '类型', type: 'select', options: typeOptions, width: 150 },
      { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 120 },
      { name: 'direction', label: '方向', type: 'select', options: DIRECTION_OPTIONS, width: 170 },
      { name: 'syncMode', label: '同步模式', type: 'select', options: SYNC_MODE_OPTIONS, width: 160 },
      { name: 'lastSyncStatus', label: '上次结果', type: 'select', options: LAST_SYNC_OPTIONS, width: 130 },
    ],
    fields,
    toolbarExtra: ({ hasPermission }) =>
      hasPermission('idsource:test') ? (
        <Button
          onClick={() => {
            setProbeType(undefined);
            setProbeConfig('');
            setProbeOpen(true);
          }}
        >
          保存前试连
        </Button>
      ) : null,
    transform: (values, mode, record) => {
      const body: Record<string, unknown> = { ...values };
      if (typeof body.cronExpression === 'string' && body.cronExpression.trim() === '') {
        body.cronExpression = null;
      }
      // 密钥后端永不明文回显，留空 = 不修改；删掉这个键，不能提交空串把库里的密文覆盖成空
      if (typeof body.webhookSecret !== 'string' || body.webhookSecret.trim() === '') {
        delete body.webhookSecret;
      }
      if (mode === 'edit' && record) {
        // 凭据键回显的 ****** 由后端 mergeSecrets 还原成库中密文；但整块配置被清空时
        // mergeSecrets 只补得回凭据键，其余键会一起丢掉，所以这里回填编辑前的配置。
        if (body.config == null) {
          body.config = record.config ?? {};
        }
        if (body.reversePushConfig == null) {
          body.reversePushConfig = record.reversePushConfig ?? null;
        }
      }
      // 上面回填的那条路径直接取服务端的 record，不经过任何面板，
      // 存量行里的 columnMapping 可能仍是一串 JSON 文本，所以归一化放在回填之后
      if (
        body.reversePushConfig !== null
        && typeof body.reversePushConfig === 'object'
        && !Array.isArray(body.reversePushConfig)
      ) {
        body.reversePushConfig = objectifyColumnMapping(body.reversePushConfig as Record<string, unknown>);
      }
      if (body.reversePushConfig == null) {
        delete body.reversePushConfig;
      }
      // config 同理：面板自己会归一，但「保存前试连」之外还有一条回填路径，
      // 而且管理员手写 JSON 时完全可能把 columnMapping 写成字符串
      if (body.config !== null && typeof body.config === 'object' && !Array.isArray(body.config)) {
        body.config = objectifyObjectBlocks(body.config as Record<string, unknown>);
      }
      return body;
    },
    actions: [
      {
        key: 'test',
        label: '测试',
        permission: 'idsource:test',
        run: async (record) => {
          const result = await post<ConnectionTest>(
            `/api/v1/identity-sources/${record.id}/test`,
            {},
            { timeout: 120_000 },
          );
          setTestResult(result);
        },
      },
      {
        key: 'schedule',
        label: '调度',
        run: async (record) => {
          const job = await get<ScheduledJob | null>(`/api/v1/identity-sources/${record.id}/schedule`);
          setSchedule({ name: record.name ?? record.code ?? `#${record.id}`, job });
        },
      },
      {
        key: 'sync',
        label: '立即同步',
        permission: 'sync:run',
        visible: (record) => record.status === 'ACTIVE' && !record.syncing,
        confirm: {
          title: '立即按该身份源配置的方向触发一次同步？',
          description:
            '任务在后台异步执行，进度与明细在「同步任务」页查看。方向为双向时先拉后推，会产生入站与出站两条任务；出站任务要求已开启「反向推送」开关，否则会被后端拒绝。',
        },
        run: async (record) => {
          // 刻意不传 direction：留空表示「按该身份源自身配置的方向执行」，由后端
          // SyncEngine.resolvePhases 展开为阶段序列。固定写 INBOUND 会使配置为双向的源
          // 永远只拉不推，而列表「方向」列仍显示双向，界面与实际行为不一致
          const jobId = await post<number>('/api/v1/sync-jobs', { sourceId: record.id });
          toastSuccess(`已发起同步，任务 ID ${jobId ?? '-'}`);
        },
      },
      {
        key: 'enable',
        label: '启用',
        permission: 'idsource:write',
        visible: (record) => record.status !== 'ACTIVE',
        confirm: { title: '启用该身份源？', description: '启用后会按 cron 重新武装定时触发。' },
        run: async (record) => {
          await patch(`/api/v1/identity-sources/${record.id}/status`, { status: 'ACTIVE' });
          toastSuccess('已启用');
        },
      },
      {
        key: 'disable',
        label: '停用',
        permission: 'idsource:write',
        danger: true,
        visible: (record) => record.status === 'ACTIVE',
        confirm: {
          title: '停用该身份源？',
          description: '停用会同时解除 cron 定时触发，但不会打断已在运行的任务。',
        },
        run: async (record) => {
          await patch(`/api/v1/identity-sources/${record.id}/status`, { status: 'DISABLED' });
          toastSuccess('已停用');
        },
      },
    ],
    detailExtra: (record) => [
      { label: '身份源 ID', value: record.id },
      { label: '冲突策略', value: record.conflictStrategy },
      { label: '合并字段', value: record.mergeFields?.join('、') },
      {
        // matchKeys 埋在 config JSON 里，键不写出来时后端走默认优先级，
        // 详情里留白会被读成「这一档没生效」，所以把默认顺序直接写出来
        label: '匹配键',
        value: matchKeysOf(record.config ?? null).join(' → ') || '默认 externalId → username → email → mobile',
      },
      { label: '落地组织', value: record.targetOrgId == null ? undefined : describeOrg(record.targetOrgId) },
      {
        label: '落地应用',
        value: record.targetAppId == null
          ? 'IAM 平台自身（app_id = 0）'
          : describeAppId(apps, record.targetAppId),
      },
      { label: '自动建号', value: record.autoCreateUser },
      { label: '自动停用', value: record.autoDisableUser },
      { label: '自动软删', value: record.autoDeleteUser },
      { label: '反向推送', value: record.reversePushEnabled },
      {
        label: '回调验签密钥',
        // 没密钥时接收端是 fail-closed 的：不写出来，「实时同步配好了却一直没动静」就无从自查
        value: record.webhookSecretSet ? '已设置' : '未设置（无密钥时源侧回调一律拒绝）',
      },
      // 只有 REALTIME 才有接收端；给其它档位也列一个地址，会被读成「填了密钥就会生效」
      ...(String(record.syncMode ?? '').toUpperCase() === 'REALTIME'
        ? [{ label: '源侧回调地址', value: `POST /api/v1/sync/callback/${record.id}` }]
        : []),
      { label: '连接器能力', value: capabilityText(record.capabilities) },
      { label: '定时已武装', value: record.scheduleArmed },
      { label: '运行中任务', value: record.runningJobId },
      { label: '创建人', value: record.createdBy },
      { label: '创建时间', value: record.createdAt ? formatTime(record.createdAt) : undefined },
      { label: '更新时间', value: record.updatedAt ? formatTime(record.updatedAt) : undefined },
      {
        label: '连接配置（凭据已脱敏）',
        value: <JsonBlock value={record.config ?? {}} maxHeight={220} />,
      },
      {
        label: '字段映射',
        value: <JsonBlock value={record.fieldMapping ?? {}} maxHeight={200} />,
      },
      {
        label: '反向推送配置（凭据已脱敏）',
        value: <JsonBlock value={record.reversePushConfig ?? {}} maxHeight={200} />,
      },
    ],
  };

  return (
    <>
      <CrudPage<IdentitySourceRow> {...config} />

      <Modal
        title="保存前试连"
        open={probeOpen}
        onCancel={() => setProbeOpen(false)}
        onOk={() => void runProbe()}
        okText="开始测试"
        cancelText="取消"
        confirmLoading={probing}
        width={720}
        destroyOnHidden
        mask={{ closable: false }}
      >
        <Hint>
          用该尚未落库的配置做一次真实连通性测试；凭据只在服务端内存中使用，不落库、不写日志、不返回。
        </Hint>
        <div style={{ marginTop: 12 }}>
          <Select
            style={{ width: 260 }}
            placeholder="选择身份源类型"
            options={typeOptions}
            value={probeType}
            onChange={(value) => {
              setProbeType(value);
              setProbeConfig('');
            }}
          />
          <Button
            style={{ marginLeft: 8 }}
            disabled={!probeMeta}
            onClick={() => setProbeConfig(exampleOf(probeMeta))}
          >
            填入示例
          </Button>
        </div>
        <div style={{ marginTop: 12 }}>
          <Input.TextArea
            rows={11}
            className="nx-mono"
            value={probeConfig}
            placeholder={exampleOf(probeMeta)}
            onChange={(event) => setProbeConfig(event.target.value)}
          />
        </div>
        {probeMeta ? (
          <div style={{ marginTop: 6 }}>
            <Hint>
              必填：
              {probeMeta.required.map((group) => `${group.label}（${group.anyOf.join(' / ')} 任填一个）`).join('；') ||
                '无'}
              ；凭据键：{probeMeta.sensitiveKeys.join('、') || '无'}
            </Hint>
          </div>
        ) : null}
      </Modal>

      <Modal
        title="连接测试结果"
        open={testResult !== null}
        onCancel={() => setTestResult(null)}
        footer={<Button onClick={() => setTestResult(null)}>关闭</Button>}
        width={700}
        destroyOnHidden
      >
        {testResult ? (
          <>
            <KeyValue
              columns={2}
              items={[
                {
                  label: '结果',
                  value: <StatusTag value={testResult.success ? 'SUCCESS' : 'FAILED'} />,
                },
                { label: '被测类型', value: testResult.type },
                {
                  label: '被测身份源',
                  value:
                    testResult.sourceCode ??
                    (testResult.sourceId == null ? '未落库配置' : `#${testResult.sourceId}`),
                },
                { label: '耗时', value: `${testResult.durationMs ?? 0} ms` },
                { label: '失败分类', value: testResult.errorType ?? undefined },
                { label: '测试时间', value: testResult.checkedAt ? formatTime(testResult.checkedAt) : undefined },
                { label: '说明', value: testResult.message },
              ]}
            />
            {testResult.suggestions && testResult.suggestions.length > 0 ? (
              <div style={{ marginTop: 14 }}>
                <Hint>处置建议</Hint>
                <ul style={{ margin: '6px 0 0', paddingLeft: 18, fontSize: 13 }}>
                  {testResult.suggestions.map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                </ul>
              </div>
            ) : null}
            {testResult.details && Object.keys(testResult.details).length > 0 ? (
              <div style={{ marginTop: 14 }}>
                <Hint>连接器补充信息（探测到的条目数等由连接器给出）</Hint>
                <div style={{ marginTop: 6 }}>
                  <JsonBlock value={testResult.details} maxHeight={240} />
                </div>
              </div>
            ) : null}
          </>
        ) : null}
      </Modal>

      <Modal
        title={schedule ? `定时同步计划 · ${schedule.name}` : '定时同步计划'}
        open={schedule !== null}
        onCancel={() => setSchedule(null)}
        footer={<Button onClick={() => setSchedule(null)}>关闭</Button>}
        width={680}
        destroyOnHidden
      >
        {schedule?.job ? (
          <KeyValue
            columns={2}
            items={[
              { label: 'cron', value: <span className="nx-mono">{schedule.job.cronExpression ?? '-'}</span> },
              { label: '固定间隔（毫秒）', value: schedule.job.fixedDelayMs },
              {
                label: '库里启用标记',
                value: <StatusTag value={schedule.job.enabled ? 'ENABLED' : 'DISABLED'} />,
              },
              {
                label: '进程内已武装',
                value: <StatusTag value={schedule.job.armed ? 'ACTIVE' : 'INACTIVE'} />,
              },
              { label: '上次执行', value: schedule.job.lastRunAt ? formatTime(schedule.job.lastRunAt) : undefined },
              {
                label: '上次执行结果',
                value: schedule.job.lastRunStatus ? (
                  <StatusTag value={schedule.job.lastRunStatus} />
                ) : undefined,
              },
              { label: '上次执行说明', value: schedule.job.lastRunMessage },
              { label: '下次执行', value: schedule.job.nextRunAt ? formatTime(schedule.job.nextRunAt) : undefined },
              { label: '累计执行次数', value: schedule.job.runCount },
              { label: '累计失败次数', value: schedule.job.failCount },
              { label: '调度键', value: schedule.job.jobKey },
              { label: '允许并发', value: schedule.job.concurrentAllowed },
            ]}
          />
        ) : schedule ? (
          <Hint>该身份源从未配置过 cron 定时同步；在编辑表单里填写「定时同步 cron」后会自动注册调度。</Hint>
        ) : null}
      </Modal>
    </>
  );
}
