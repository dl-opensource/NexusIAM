import type { RegisterField } from '@/api/auth';

/**
 * 注册表单的字段契约：门户（pages/login/RegisterPage）与控制台（pages/brand/LoginPagesPage 的实时预览）共用该实现。
 *
 * <p>门户是终端用户实际看到的画面，预览与门户不一致时管理员无法判断应以哪一侧为准。
 * 因此类型归一化、恒定字段、扩展属性合并全部集中在这里，两边调用同一份代码。</p>
 *
 * <p>服务端对应实现是 {@code com.nexusiam.auth.RegisterService}（mergeFields / attributeFields / normalizeType），
 * 修改这里时必须一并核对：三处口径不一致的表现是「配置后不生效」，且错误直接返回终端用户。</p>
 */

/** 词条查询：门户传 usePortalPage 的 t；控制台预览不做多语言，传 identityTranslate 即可 */
export type Translate = (key: string, fallback?: string) => string;

/** 控制台预览不参与门户的多语言切换，一律取词条的中文兜底值 */
export function identityTranslate(key: string, fallback?: string): string {
  return fallback ?? key;
}

/**
 * 注册字段的七种规范类型，与后端 {@code RegisterService.FIELD_TYPES} 一一对应。
 *
 * 类型串必须与后端逐一对应：未识别的串会落到 default 变成单行文本，
 * 管理员选了「多行文本」而门户仍给单行框，配了也看不出哪里不对。
 */
export type FieldType = 'text' | 'email' | 'mobile' | 'password' | 'select' | 'date' | 'textarea';

/**
 * 类型下拉与字段参考用的中文名。
 *
 * 声明成 {@code Record<FieldType, string>} 是刻意的：以后加了类型而忘了给中文名，tsc 直接报错，
 * 而不是等管理员在下拉里找不到、或者预览画不出控件才发现。
 * 键序与后端 {@code RegisterService.FIELD_TYPES} 保持一致。
 */
export const FIELD_TYPE_LABELS: Record<FieldType, string> = {
  text: '单行文本',
  email: '邮箱',
  mobile: '手机号',
  password: '口令',
  select: '下拉选择',
  date: '日期',
  textarea: '多行文本',
};

/** 每种类型在门户上渲染成什么控件，以及配置时要注意什么。字段参考面板直接展示这一段。 */
export const FIELD_TYPE_HINTS: Record<FieldType, string> = {
  text: '单行输入框。无法识别的类型串一律按它渲染',
  email: '单行输入框 + 邮箱格式校验；字段名为 email 或类型为 email 时，它就是「邮箱验证码注册」的收件地址',
  mobile: '单行输入框 + 手机号格式校验；字段名为 mobile / phone 或类型为 mobile 时，可作为短信核验通道',
  password: '口令输入框，浏览器不会拿已存的登录口令自动填充',
  select: '下拉选择。必须同时填候选项，否则门户会退化成单行输入框',
  date: '浏览器原生日期选择器，提交的是 YYYY-MM-DD 文本',
  textarea: '多行输入框，最多 512 字。不要用它收 JSON 之类的长文本，超出部分会被静默截断',
};

export const FIELD_TYPE_OPTIONS = (Object.keys(FIELD_TYPE_LABELS) as FieldType[]).map((value) => ({
  value,
  label: FIELD_TYPE_LABELS[value],
}));

export interface NormalizedField {
  name: string;
  label: string;
  type: FieldType;
  required: boolean;
  placeholder?: string;
  options: { label: string; value: string }[];
}

export type VerifyChannel = 'EMAIL' | 'MOBILE';

export const CONFIRM_FIELD = 'confirmPassword';

/** 页面自己渲染的键，不是租户配的注册字段，混入 extras 会被后端按「不支持的注册字段」拒绝。 */
export const RESERVED_FIELDS = new Set(['verificationCode', 'agreementAccepted', 'extras']);

/**
 * 只做前端比对的「确认口令」类字段。
 *
 * 它跟着 extras 提交的话，用户行的 extra 里就会留下一份明文口令副本 ——
 * 备份库、慢查询日志、审计导出都会带着它走，而它对后端没有任何用处。
 */
export const CLIENT_ONLY_FIELDS = new Set([
  'confirmpassword',
  'confirm_password',
  'repeatpassword',
  'retypepassword',
  'password2',
]);

/** 后端 extras 单值长度上限，超出的部分它自己会拒，前端先在输入框上封顶。 */
export const MAX_EXTRA_VALUE_LENGTH = 512;

/**
 * UserAttrSchemaVO 里与注册表单有关的那几列。
 *
 * GET /api/v1/user-attr-schemas 返回的已经是 status=ACTIVE 且按 sortNo 排好序的列表，
 * 与后端 {@code RegisterService.attributeFields} 读的 {@code activeSchemas(tenantId)} 是同一批数据。
 */
export interface RegisterAttrSchema {
  fieldKey?: string | null;
  fieldLabel?: string | null;
  /** STRING / NUMBER / BOOLEAN / DATE / ENUM / JSON，UserAttrSchemaSaveRequest 用 @Pattern 闭合了取值 */
  fieldType?: string | null;
  enumOptions?: string[] | null;
  required?: boolean | null;
  showOnRegister?: boolean | null;
  sortNo?: number | null;
  status?: string | null;
}

export function str(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

export function trimmed(value: unknown): string {
  return str(value).trim();
}

export function textOrUndefined(value: unknown): string | undefined {
  const text = trimmed(value);
  return text ? text : undefined;
}

export function normalizeType(raw: string | null | undefined): FieldType {
  switch ((raw ?? '').trim().toLowerCase()) {
    case 'password':
      return 'password';
    case 'email':
    case 'mail':
      return 'email';
    case 'mobile':
    case 'tel':
    case 'phone':
    case 'sms':
      return 'mobile';
    case 'select':
    case 'dropdown':
    case 'choice':
    case 'radio':
    case 'combobox':
      return 'select';
    case 'date':
    case 'datetime':
    case 'birthday':
      return 'date';
    case 'textarea':
    case 'multiline':
      return 'textarea';
    default:
      return 'text';
  }
}

export function selectOptions(raw: RegisterField['options']): { label: string; value: string }[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  const options: { label: string; value: string }[] = [];
  raw.forEach((item) => {
    // 纯字符串形态（["男","女"]）也要吃：后端 optionsOf 同样接受它，而控制台的候选项编辑器存的就是这种形态。
    // 只接受 {value,label} 时，同一份配置在门户与预览里会退化成单行输入框，管理员配好的下拉会消失
    const value = typeof item === 'string' ? textOrUndefined(item) : textOrUndefined(item?.value);
    // 没有提交值的候选项选中后不产生任何值，后端 extras 里会多一个空串
    if (!value) {
      return;
    }
    const label = typeof item === 'string' ? value : textOrUndefined(item?.label);
    options.push({ value, label: label ?? value });
  });
  return options;
}

/** 字段标签：管理员配的文案优先，没配就按字段名去词条表找，最后回落到字段名本身。 */
export const FIELD_I18N_KEYS: Record<string, string | undefined> = {
  username: 'register.username',
  displayname: 'register.displayName',
  email: 'register.email',
  mobile: 'register.mobile',
  password: 'register.password',
  confirmpassword: 'register.confirmPassword',
  verificationcode: 'register.verificationCode',
  invitationcode: 'register.invitationCode',
};

export function labelOf(name: string, configured: string | null | undefined, t: Translate): string {
  const text = textOrUndefined(configured);
  if (text) {
    return text;
  }
  const key = FIELD_I18N_KEYS[name.toLowerCase()];
  return key ? t(key, name) : name;
}

export function normalizeChannel(raw: string | null | undefined): VerifyChannel | null {
  switch ((raw ?? '').trim().toUpperCase()) {
    case 'EMAIL':
    case 'MAIL':
      return 'EMAIL';
    case 'MOBILE':
    case 'SMS':
    case 'PHONE':
      return 'MOBILE';
    default:
      return null;
  }
}

/** 后端没给通道列表时（渲染契约没取到）按字段自己推一遍，规则与 RegisterService.verifyChannelsOf 一致。 */
export function channelsOf(fields: NormalizedField[]): VerifyChannel[] {
  const channels: VerifyChannel[] = [];
  fields.forEach((field) => {
    const name = field.name.toLowerCase();
    if ((name === 'email' || field.type === 'email') && !channels.includes('EMAIL')) {
      channels.push('EMAIL');
    }
    if ((name === 'mobile' || name === 'phone' || field.type === 'mobile') && !channels.includes('MOBILE')) {
      channels.push('MOBILE');
    }
  });
  return channels;
}

/**
 * 后端下发的字段定义 → 前端要渲染的字段列表。
 *
 * 三件事在这里一次做完：丢掉渲染不出来的（没有名字、重名、只在前端比对的），
 * 归一化类型串（历史配置里存着 TEXT / TEL 这类大写枚举，管理员还能手填），补上恒定必填的那几个字段。
 */
export function buildFields(
  raw: readonly (RegisterField | null | undefined)[] | null | undefined,
  t: Translate,
): NormalizedField[] {
  const fields: NormalizedField[] = [];
  (raw ?? []).forEach((item) => {
    const name = typeof item?.name === 'string' ? item.name.trim() : '';
    // 没有名字的字段提交不上去（extras 的键就是字段名），渲染出来也不会被提交
    if (!name || RESERVED_FIELDS.has(name) || CLIENT_ONLY_FIELDS.has(name.toLowerCase())) {
      return;
    }
    // 重名只取第一条：表单里同名两项会互相覆盖值，用户看不出值被哪一项覆盖
    if (fields.some((field) => field.name === name)) {
      return;
    }
    const options = selectOptions(item?.options);
    const type = normalizeType(item?.type);
    fields.push({
      name,
      label: labelOf(name, item?.label, t),
      // 下拉没有候选项时退化成文本框，避免渲染一个点不开的下拉
      type: type === 'select' && options.length === 0 ? 'text' : type,
      required: item?.required === true || name === 'username' || name === 'password',
      placeholder: textOrUndefined(item?.placeholder),
      options,
    });
  });
  return pinRequiredFields(fields, t);
}

/**
 * username / password 由后端恒定固定为必填，管理员在 registerFields 中漏配时前端也须渲染输入框，
 * 否则注册请求无法发出；确认口令紧跟口令之后，中间插入自定义字段会使用户填完才发现两处不一致。
 */
export function pinRequiredFields(fields: NormalizedField[], t: Translate): NormalizedField[] {
  const result = [...fields];
  if (!result.some((field) => field.name === 'username')) {
    result.unshift({
      name: 'username',
      label: t('register.username', '用户名'),
      type: 'text',
      required: true,
      placeholder: t('register.usernameHint', '2-64 位字母、数字与 . _ @ -'),
      options: [],
    });
  }
  if (!result.some((field) => field.name === 'password')) {
    result.push({
      name: 'password',
      label: t('register.password', '口令'),
      type: 'password',
      required: true,
      options: [],
    });
  }
  const passwordIndex = result.findIndex((field) => field.name === 'password');
  result.splice(passwordIndex + 1, 0, {
    name: CONFIRM_FIELD,
    label: t('register.confirmPassword', '确认口令'),
    type: 'password',
    required: true,
    options: [],
  });
  return result;
}

/**
 * 应当出现在注册表单上的扩展属性，口径与后端 {@code RegisterService.attributeFields} 一致。
 *
 * {@code showOnRegister} 是管理员的显式选择；{@code required} 则不看展示开关一律带上 ——
 * 「必填但不展示」会让自助注册失败：表单不问，建号时 UserAttributeService.validate 抛
 * ATTR_SCHEMA_INVALID，错误直接返回终端用户。必填字段被强行带上来时，
 * {@link forcedAttributeKeys} 列出它们，便于在界面上提示管理员补勾或取消必填。
 */
export function attributeFields(schemas: readonly (RegisterAttrSchema | null | undefined)[]): RegisterField[] {
  const fields: RegisterField[] = [];
  schemas.forEach((schema) => {
    const key = textOrUndefined(schema?.fieldKey);
    if (!key) {
      return;
    }
    const required = schema?.required === true;
    const shown = schema?.showOnRegister === true;
    if (!required && !shown) {
      return;
    }
    const type = attributeType(schema?.fieldType);
    fields.push({
      name: key,
      label: textOrUndefined(schema?.fieldLabel) ?? key,
      type,
      required,
      options: attributeOptions(schema, type),
    });
  });
  return fields;
}

/** 必填但未勾选「注册页展示」的扩展属性：后端仍将其写入表单，仅记录一条 warn 日志。 */
export function forcedAttributeKeys(schemas: readonly (RegisterAttrSchema | null | undefined)[]): string[] {
  return schemas
    .filter((schema) => schema?.required === true && schema?.showOnRegister !== true)
    .map((schema) => textOrUndefined(schema?.fieldKey) ?? '')
    .filter((key) => key !== '');
}

/** 扩展属性的六种类型 → 前端契约，与后端 {@code RegisterService.attributeType} 一致。 */
function attributeType(raw: string | null | undefined): FieldType {
  switch ((raw ?? 'STRING').trim().toUpperCase()) {
    case 'DATE':
      return 'date';
    case 'ENUM':
    case 'BOOLEAN':
      return 'select';
    // NUMBER / JSON / STRING 都按单行文本收：契约里没有数字控件，
    // 而多行框有 512 字上限，一段长 JSON 会被静默截断
    default:
      return 'text';
  }
}

/** ENUM 的候选项取自 Schema 的 enumOptions；BOOLEAN 没有候选项列，但校验只接受 true / false 两个字面量。 */
function attributeOptions(schema: RegisterAttrSchema | null | undefined, type: FieldType) {
  const fieldType = (schema?.fieldType ?? 'STRING').trim().toUpperCase();
  if (fieldType === 'BOOLEAN') {
    return [
      { value: 'true', label: '是' },
      { value: 'false', label: '否' },
    ];
  }
  if (fieldType !== 'ENUM' || type !== 'select') {
    return undefined;
  }
  const options = (schema?.enumOptions ?? [])
    .map((value) => textOrUndefined(value))
    .filter((value): value is string => value !== undefined)
    .map((value) => ({ value, label: value }));
  return options.length > 0 ? options : undefined;
}

/**
 * 页面配置中的注册字段 + 本租户扩展属性 → 门户实际渲染的字段列表，
 * 逐条对齐后端 {@code RegisterService.mergeFields}：username / password 恒定排在最前且恒定必填，
 * 同名冲突时文案以页面配置为准、类型与候选项以 Schema 为准、必填取两者的「或」。
 *
 * 顺序也对齐后端：username、password 先入表，其余按配置顺序排在后面。
 * 缺少该步骤会使同一个邮箱字段在预览中排在口令前面、在门户上排在确认口令后面，两张表单不一致。
 */
export function mergeRegisterFields(
  configured: readonly (RegisterField | null | undefined)[] | null | undefined,
  schemas: readonly (RegisterAttrSchema | null | undefined)[],
  passwordPlaceholder?: string,
): RegisterField[] {
  const byName = new Map<string, RegisterField>();
  const order: string[] = [];
  const put = (field: RegisterField) => {
    const name = textOrUndefined(field.name);
    if (!name) {
      return;
    }
    if (!byName.has(name)) {
      order.push(name);
    }
    byName.set(name, field);
  };

  put({ name: 'username', label: '用户名', type: 'text', required: true, placeholder: '2-64 位字母、数字与 . _ @ -' });
  // 门户上这里的占位提示由当前生效的口令策略实时生成（至少 N 位，含大写字母…），
  // 控制台无法取得该策略时留空，由预览注明，不构造一个提示
  put({ name: 'password', label: '口令', type: 'password', required: true, placeholder: passwordPlaceholder });

  (configured ?? []).forEach((raw) => {
    const name = textOrUndefined(raw?.name);
    if (!name) {
      return;
    }
    const incoming: RegisterField = {
      name,
      label: textOrUndefined(raw?.label) ?? name,
      type: raw?.type,
      required: raw?.required === true,
      placeholder: textOrUndefined(raw?.placeholder),
      options: raw?.options,
    };
    const pinned = byName.get(name);
    if (!pinned) {
      put(incoming);
      return;
    }
    // 与 username / password 同名时只接受文案改动，类型和必填由服务端固定
    put({
      ...incoming,
      type: pinned.type,
      required: true,
      placeholder: incoming.placeholder ?? pinned.placeholder,
    });
  });

  attributeFields(schemas).forEach((field) => {
    const name = textOrUndefined(field.name);
    if (!name) {
      return;
    }
    const existing = byName.get(name);
    if (!existing) {
      put(field);
      return;
    }
    put({
      name,
      label: existing.label,
      type: field.type,
      required: existing.required === true || field.required === true,
      placeholder: existing.placeholder,
      options: field.options ?? existing.options,
    });
  });

  return order.map((name) => byName.get(name)).filter((field): field is RegisterField => field !== undefined);
}
