import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  Alert,
  Anchor,
  Button,
  Checkbox,
  Col,
  ConfigProvider,
  Drawer,
  Form,
  Grid,
  Input,
  InputNumber,
  Modal,
  Row,
  Segmented,
  Select,
  Space,
  Switch,
  Tag,
  theme as antdTheme,
  Typography,
  type TableColumnsType,
} from 'antd';
import {
  ArrowDownOutlined,
  ArrowUpOutlined,
  DeleteOutlined,
  PlusOutlined,
} from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import type { BrandConfig, FooterLink, LoginPageConfig, LoginPageSnapshot, RegisterField } from '@/api/auth';
import { get, post, reasonOf, type PageResult } from '@/api/client';
import { describeIamField, findIamField, IamFieldUsage, useIamFields, type IamFieldOption } from '@/api/meta';
import { AssetImageUpload, IMAGE_SPECS } from '@/components/AssetImageUpload';
import { DataTable } from '@/components/DataTable';
import { IamFieldSelect } from '@/components/IamFieldSelect';
import { PageContainer } from '@/components/PageContainer';
import { ConfirmAction, Hint, JsonBlock, KeyValue, SectionPanel, StatusTag, ToneTag, Toolbar } from '@/components/ui';
import { useLoginPage } from '@/hooks/useLoginPage';
import { portalTitleText } from '@/hooks/usePortalPage';
import { usePagedTable } from '@/hooks/usePagedTable';
import { AgreementCheckbox } from '@/pages/login/AgreementCheckbox';
import { LoginShell } from '@/pages/login/LoginShell';
import { METHOD_LABELS, resolveMethods, type LoginMethod } from '@/pages/login/methods';
import {
  attributeFields,
  buildFields,
  channelsOf,
  FIELD_TYPE_HINTS,
  FIELD_TYPE_LABELS,
  FIELD_TYPE_OPTIONS,
  forcedAttributeKeys,
  identityTranslate,
  mergeRegisterFields,
  normalizeType,
  type FieldType,
  type RegisterAttrSchema,
  type VerifyChannel,
} from '@/pages/login/registerContract';
import { controlOf } from '@/pages/login/registerControls';
import { useBrand } from '@/store/brand';
import { toastSuccess } from '@/store/feedback';
import { headerTotalHeight, usePreferences } from '@/store/preferences';
import { useSession } from '@/store/session';
import { presetOf as themePresetOf } from '@/theme/presets';
import { portalThemeScope, resolveConsoleTheme, themeModeOf, type ThemeMode } from '@/theme/tokens';
import { formatTime } from '@/utils/format';
import { jsonRule } from '@/utils/json';

/** LoginPageService.PAGE_TYPES，后端 normalizePageType 之外的取值一律 400 */
type PageType = 'LOGIN' | 'REGISTER' | 'FORGOT' | 'MFA' | 'CONSENT';

const PAGE_TYPE_LABELS: Record<PageType, string> = {
  LOGIN: '登录页',
  REGISTER: '注册页',
  FORGOT: '找回密码页',
  MFA: '二次验证页',
  CONSENT: '授权同意页',
};

const PAGE_TYPE_OPTIONS: { label: string; value: PageType }[] = [
  { label: PAGE_TYPE_LABELS.LOGIN, value: 'LOGIN' },
  { label: PAGE_TYPE_LABELS.REGISTER, value: 'REGISTER' },
  { label: PAGE_TYPE_LABELS.FORGOT, value: 'FORGOT' },
  { label: PAGE_TYPE_LABELS.MFA, value: 'MFA' },
  { label: PAGE_TYPE_LABELS.CONSENT, value: 'CONSENT' },
];

/** LoginPageService.METHOD_DEFAULT_ORDER，methodOrder 为空时后端按此顺序 */
const METHOD_KEYS = ['PASSWORD', 'SMS_OTP', 'EMAIL_OTP', 'PASSKEY', 'SOCIAL', 'ENTERPRISE_SSO', 'MAGIC_LINK'];

/**
 * 默认方式的「不设」取值。
 *
 * 后端 saveDraft 跳过 null，用 undefined 表达清空会保留上一份草稿的旧值，
 * 界面显示为空而门户仍使用原默认方式；空串按文本清空处理，语义一致。
 */
const NO_DEFAULT_METHOD = '';

// LoginShell 只实现了这四种版式，其余取值会被当成 CENTER_CARD
const LAYOUT_OPTIONS = [
  { label: '居中卡片', value: 'CENTER_CARD' },
  { label: '左右分栏', value: 'SPLIT_SCREEN' },
  { label: '全屏背景', value: 'FULLSCREEN' },
  { label: '极简无边框', value: 'MINIMAL' },
];

/**
 * 恒定字段：后端 RegisterService.mergeFields 固定写入的字段，以及门户自行渲染的两个字段。
 *
 * 它们不出现在下面的「注册字段」列表里，也不应被配置：username / password 配置后仅可修改文案，
 * confirmPassword / verificationCode 配置后会被前后端一并丢弃，保留会让管理员误认为删除即生效。
 */
const PINNED_FIELD_ROWS: { name: string; label: string; note: string }[] = [
  {
    name: 'username',
    label: '用户名',
    note: '恒定必填、恒为单行文本。配进「注册字段」仅可修改显示名与占位提示，类型与必填由服务端固定',
  },
  {
    name: 'password',
    label: '口令',
    note: '恒定必填。门户上的占位提示由当前生效口令策略实时生成，控制台无法获取该策略，预览中留空',
  },
  {
    name: 'confirmPassword',
    label: '确认口令',
    note: '门户在口令之后渲染，仅在前端比对、不提交。配进「注册字段」会被丢弃，以避免明文口令副本写入用户行的 extra',
  },
  {
    name: 'verificationCode',
    label: '验证码',
    note: '「注册后需验证」开启且字段含邮箱或手机号时，由门户追加在最后一项，不是可配置的注册字段',
  },
];

/**
 * 配置后不会出现在门户上的字段名，以及各自的原因。
 *
 * 这些名字会被前后端直接丢弃（门户 RESERVED_FIELDS / CLIENT_ONLY_FIELDS，后端同名过滤）。
 * 不在录入时拦截，则保存、发布、刷新后字段仍不出现，且全程无错误提示。
 */
const REJECTED_FIELD_NAMES: Record<string, string> = {
  verificationcode: '验证码由门户在「注册后需验证」生效时追加在最后一项，不是可配置的注册字段',
  agreementaccepted: '协议勾选由下方「协议确认」栏控制，它不作为字段提交',
  extras: 'extras 是后端装载扩展字段的容器名，占用它会让整份注册请求被判为非法',
  confirmpassword: '确认口令由门户在口令之后渲染、仅在前端比对不提交，配进来会被丢弃，以避免明文口令副本写入用户行的 extra',
  confirm_password: '确认口令由门户在口令之后渲染、仅在前端比对不提交，配进来会被丢弃，以避免明文口令副本写入用户行的 extra',
};

/**
 * {@code RegisterService.FIRST_CLASS_FIELDS} 中会被注册流程读取的字段名。
 *
 * <p>它们不在 {@code RegisterFieldProvider} 的候选清单里：各自还需通过唯一性、口令策略、
 * 验证码归属核验与查重，不能按普通文本采集。但配在「注册字段」里有效：门户按该行渲染，
 * 提交时走 RegisterRequest 的一级字段，{@code splitExtras} 会忽略 extras 里的同名键。
 * 出厂默认配置中唯一的一行是 email。</p>
 *
 * <p>因此「不在候选清单里」对它们不构成告警，下拉框将其归入「历史值」分组也不属于过期配置。
 * 缺少该豁免时，全新安装的注册页会全部显示黄色告警，告警将失去提示作用。
 * verificationCode / agreementAccepted / extras / confirmPassword 同样是一级键，
 * 但它们在门户侧不提交，已由 {@link REJECTED_FIELD_NAMES} 强制拦截。</p>
 */
const REGISTER_FIRST_CLASS_FIELDS = new Set([
  'username',
  'password',
  'email',
  'mobile',
  'mobileCountryCode',
  'displayName',
  'invitationCode',
]);

/**
 * 字段目录的类型 → 注册表单契约的七种控件，口径与后端 {@code RegisterService.attributeType} 一致。
 *
 * <p>number / list 在契约中没有对应控件，一律按单行文本采集：多行框有 512 字上限，
 * 长文本会被静默截断，且超长数字串不属于注册页应采集的内容。</p>
 */
function registerControlOf(type: string | null | undefined): FieldType {
  switch ((type ?? '').trim().toLowerCase()) {
    case 'date':
      return 'date';
    case 'select':
    case 'boolean':
      return 'select';
    case 'email':
      return 'email';
    case 'mobile':
      return 'mobile';
    case 'textarea':
      return 'textarea';
    default:
      return 'text';
  }
}

/**
 * 字段目录条目转换为注册字段列表行。
 *
 * <p>候选取自后端，不在前端复制清单：复制件与 {@code RegisterFieldProvider} 不一致时，
 * 追加字段的值仅落入 {@code extra.registration.fields} 快照，不进入用户列，且不报错、不记日志。</p>
 *
 * <p>不含候选项：目录仅声明字段类型为下拉，不提供该租户的候选值。类型为下拉但无候选项时，
 * 该行校验阻止保存，门户侧亦退化为单行输入框。</p>
 */
function presetOf(option: IamFieldOption): RegisterField {
  return {
    name: option.name,
    label: option.label || option.name,
    type: registerControlOf(option.type),
    required: false,
  };
}

const VERSION_STATE_MAP: Record<string, { text: string; color?: string }> = {
  DRAFT: { text: '草稿', color: 'warning' },
  PUBLISHED: { text: '已发布', color: 'success' },
  ARCHIVED: { text: '已归档', color: 'default' },
};

const DIFF_TYPE_MAP: Record<string, { text: string; color?: string }> = {
  ADDED: { text: '新增', color: 'success' },
  REMOVED: { text: '删除', color: 'error' },
  MODIFIED: { text: '修改', color: 'warning' },
};

/**
 * GET /api/v1/login-pages/{pageType}：nxi_login_page_config 实体，开关列是 0/1，JSON 列在主表里是字符串。
 * 草稿快照（/draft/latest）字段同名，但 JSON 列已是结构化对象，下面的 listOf / jsonTextOf 兼容这两种形态。
 */
interface LoginPageEntity {
  id?: number;
  tenantId?: number;
  pageType?: string;
  layout?: string;
  splitRatio?: number | null;
  splitImageAssetId?: number | null;
  showLogo?: number | null;
  showSlogan?: number | null;
  showBackground?: number | null;
  showLanguageSwitch?: number | null;
  showThemeSwitch?: number | null;
  showFooter?: number | null;
  titleText?: string | null;
  subtitleText?: string | null;
  submitButtonText?: string | null;
  registerLinkText?: string | null;
  forgotLinkText?: string | null;
  enablePassword?: number | null;
  enableSmsOtp?: number | null;
  enableEmailOtp?: number | null;
  enablePasskey?: number | null;
  enableSocial?: number | null;
  enableEnterpriseSso?: number | null;
  enableMagicLink?: number | null;
  enableCaptcha?: number | null;
  defaultMethod?: string | null;
  methodOrder?: string | null;
  socialProviders?: string | null;
  registerFields?: string | null;
  allowSelfRegister?: number | null;
  registerNeedVerify?: number | null;
  registerAutoActivate?: number | null;
  registerCaptcha?: number | null;
  agreementRequired?: number | null;
  agreementText?: string | null;
  agreementLinks?: string | null;
  customCss?: string | null;
  customJs?: string | null;
  customHtmlTop?: string | null;
  customHtmlBottom?: string | null;
  i18nOverrides?: string | null;
  mobileOptimized?: number | null;
  status?: string | null;
  updatedAt?: string | null;
  updatedBy?: string | null;
}

/** GET /api/v1/login-pages/{pageType}/preview：BrandPort.LoginPageView，config 已合并品牌上下文与资源 URL */
interface LoginPageView {
  tenantId?: number;
  pageType?: string;
  layout?: string;
  config?: ResolvedPageConfig;
  socialProviders?: SocialButton[];
  registerFields?: RegisterField[];
  enabledMethods?: string[];
  defaultMethod?: string;
  i18n?: Record<string, string>;
  cssVariables?: Record<string, string>;
  allowSelfRegister?: boolean;
  configVersion?: number;
}

/**
 * GET /api/v1/login-pages/{pageType}/preview 的 config。
 *
 * 后端为 {@code toSnapshot(entity)} 叠加资源 URL 与品牌上下文，键集与门户使用的
 * {@link LoginPageSnapshot} 完全一致，因此这里复用同一个类型，不另建窄接口。
 * 窄接口会漏字段，每漏一个开关都会使「服务端解析」预览比门户少渲染一项
 * （注册页的验证码行、协议勾选、图形验证码）。
 */
type ResolvedPageConfig = LoginPageSnapshot;

/** GET /api/v1/login-pages/available-idps 的单行，读 nxi_upstream_idp */
interface AvailableIdp {
  idpCode?: string;
  label?: string;
  icon?: string;
  logo?: string;
  sort?: number;
  enabled?: boolean;
}

/** nxi_login_page_config.social_providers 的元素：{idpCode,label,icon,sort,enabled} */
interface SocialButton {
  idpCode?: string;
  label?: string;
  icon?: string;
  logo?: string;
  sort?: number;
  enabled?: boolean;
}

/** GET /api/v1/login-pages/{pageType}/versions 的单行 */
interface ConfigVersion {
  id: number;
  version: number;
  state?: string;
  snapshot?: string;
  changeNote?: string;
  publishedAt?: string;
  publishedBy?: string;
  createdAt?: string;
  createdBy?: string;
}

/** GET /api/v1/login-pages/diff 的单行 */
interface DiffRow {
  field?: string;
  left?: unknown;
  right?: unknown;
  changeType?: string;
}

/** 表单值：开关一律用布尔，JSON 列用文本编辑，methodOrder 用字符串数组 */
interface FormValues {
  layout?: string;
  splitRatio?: number | null;
  splitImageAssetId?: number | null;
  showLogo?: boolean;
  showSlogan?: boolean;
  showBackground?: boolean;
  showLanguageSwitch?: boolean;
  showThemeSwitch?: boolean;
  showFooter?: boolean;
  mobileOptimized?: boolean;
  titleText?: string;
  subtitleText?: string;
  submitButtonText?: string;
  registerLinkText?: string;
  forgotLinkText?: string;
  enablePassword?: boolean;
  enableSmsOtp?: boolean;
  enableEmailOtp?: boolean;
  enablePasskey?: boolean;
  enableSocial?: boolean;
  enableEnterpriseSso?: boolean;
  enableMagicLink?: boolean;
  enableCaptcha?: boolean;
  defaultMethod?: string;
  methodOrder?: string[];
  socialProviders?: SocialButton[];
  registerFields?: RegisterField[];
  allowSelfRegister?: boolean;
  registerNeedVerify?: boolean;
  registerAutoActivate?: boolean;
  registerCaptcha?: boolean;
  agreementRequired?: boolean;
  agreementText?: string;
  agreementLinks?: string;
  customCss?: string;
  customJs?: string;
  customHtmlTop?: string;
  customHtmlBottom?: string;
  i18nOverrides?: string;
  changeNote?: string;
}

function textOf(value: unknown): string | undefined {
  return value == null ? undefined : String(value);
}

/**
 * 优先取服务端解析结果，空串按「未配置」处理。
 *
 * 不可一律使用 ??：租户清空品牌简介后下发的是空串而非 null，
 * 空串会覆盖控制台当前品牌中的有效值，使预览把「有值」渲染成「无值」。
 */
function firstText(primary: string | undefined | null, fallback?: string): string | undefined {
  return primary && primary.trim() !== '' ? primary : fallback;
}

function numberOf(value: unknown): number | undefined {
  if (typeof value === 'number' && !Number.isNaN(value)) {
    return value;
  }
  if (typeof value === 'string' && value.trim() !== '' && !Number.isNaN(Number(value))) {
    return Number(value);
  }
  return undefined;
}

function flagOf(value: unknown): boolean {
  return numberOf(value) === 1;
}

/** 未挂载的开关不提交：后端 saveDraft 跳过 null，等于保持原值 */
function bit(value?: boolean): number | undefined {
  if (value == null) {
    return undefined;
  }
  return value ? 1 : 0;
}

function listOf<T>(value: unknown): T[] {
  if (Array.isArray(value)) {
    return value as T[];
  }
  if (typeof value === 'string' && value.trim() !== '') {
    try {
      const parsed: unknown = JSON.parse(value);
      return Array.isArray(parsed) ? (parsed as T[]) : [];
    } catch {
      return [];
    }
  }
  return [];
}

/** JSON 列在主表里是字符串、在版本快照里已是对象，两种形态都要能回填成可编辑文本 */
function jsonTextOf(value: unknown): string | undefined {
  if (value == null) {
    return undefined;
  }
  return typeof value === 'string' ? value : JSON.stringify(value, null, 2);
}

function parseJson(value: string | undefined, empty: unknown): unknown {
  const text = value?.trim();
  if (!text) {
    return empty;
  }
  try {
    return JSON.parse(text);
  } catch {
    return empty;
  }
}

function splitOrder(value?: string | null): string[] {
  const list = (value ?? '')
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item !== '');
  return list.length > 0 ? list : [...METHOD_KEYS];
}

/**
 * 加载进编辑器前把历史配置的类型串归一化成七种规范取值。
 *
 * 历史配置的类型栏为自由输入的 AutoComplete，候选项是 TEXT / TEL / TEXTAREA 这类大写枚举，
 * 库中存储的即这些字面量。直接写入新的 Select 会显示为不匹配任何选项的裸串，
 * 使管理员误认为需要重新选择才生效，而后端已接受该值。
 */
function normalizeRegisterFields(raw: RegisterField[]): RegisterField[] {
  return raw.map((field) => (field ? { ...field, type: normalizeType(field.type) } : field));
}

function toFormValues(source: LoginPageEntity): FormValues {
  return {
    layout: textOf(source.layout),
    splitRatio: numberOf(source.splitRatio),
    splitImageAssetId: numberOf(source.splitImageAssetId) ?? null,
    showLogo: flagOf(source.showLogo),
    showSlogan: flagOf(source.showSlogan),
    showBackground: flagOf(source.showBackground),
    showLanguageSwitch: flagOf(source.showLanguageSwitch),
    showThemeSwitch: flagOf(source.showThemeSwitch),
    showFooter: flagOf(source.showFooter),
    mobileOptimized: flagOf(source.mobileOptimized),
    titleText: textOf(source.titleText),
    subtitleText: textOf(source.subtitleText),
    submitButtonText: textOf(source.submitButtonText),
    registerLinkText: textOf(source.registerLinkText),
    forgotLinkText: textOf(source.forgotLinkText),
    enablePassword: flagOf(source.enablePassword),
    enableSmsOtp: flagOf(source.enableSmsOtp),
    enableEmailOtp: flagOf(source.enableEmailOtp),
    enablePasskey: flagOf(source.enablePasskey),
    enableSocial: flagOf(source.enableSocial),
    enableEnterpriseSso: flagOf(source.enableEnterpriseSso),
    enableMagicLink: flagOf(source.enableMagicLink),
    enableCaptcha: flagOf(source.enableCaptcha),
    defaultMethod: textOf(source.defaultMethod),
    methodOrder: splitOrder(source.methodOrder),
    socialProviders: listOf<SocialButton>(source.socialProviders),
    registerFields: normalizeRegisterFields(listOf<RegisterField>(source.registerFields)),
    allowSelfRegister: flagOf(source.allowSelfRegister),
    registerNeedVerify: flagOf(source.registerNeedVerify),
    registerAutoActivate: flagOf(source.registerAutoActivate),
    registerCaptcha: flagOf(source.registerCaptcha),
    agreementRequired: flagOf(source.agreementRequired),
    agreementText: textOf(source.agreementText),
    agreementLinks: jsonTextOf(source.agreementLinks),
    customCss: textOf(source.customCss),
    customJs: textOf(source.customJs),
    customHtmlTop: textOf(source.customHtmlTop),
    customHtmlBottom: textOf(source.customHtmlBottom),
    i18nOverrides: jsonTextOf(source.i18nOverrides),
    changeNote: undefined,
  };
}

/**
 * 表单值 → LoginPageSaveRequest。
 *
 * 后端把请求序列化成 Map 再逐字段合并到基线快照上，null（以及 JSON 中不存在的键）等于「保持原值」，
 * 因此切换页面类型时被隐藏的分组不会被误清空。清空文本提交空串，清空列表提交空数组，
 * 解绑图片提交 0（见 SnapshotMerge）。
 */
function toPayload(pageType: PageType, values: FormValues): Record<string, unknown> {
  return {
    pageType,
    layout: values.layout,
    splitRatio: values.splitRatio ?? undefined,
    // 资源 ID 是数值列，没有空串可提交，按 0 上报「解绑」（与品牌配置同一套约定，资产主键从 1 起）
    splitImageAssetId: values.splitImageAssetId ?? 0,
    showLogo: bit(values.showLogo),
    showSlogan: bit(values.showSlogan),
    showBackground: bit(values.showBackground),
    showLanguageSwitch: bit(values.showLanguageSwitch),
    showThemeSwitch: bit(values.showThemeSwitch),
    showFooter: bit(values.showFooter),
    mobileOptimized: bit(values.mobileOptimized),
    titleText: values.titleText?.trim(),
    subtitleText: values.subtitleText?.trim(),
    submitButtonText: values.submitButtonText?.trim(),
    registerLinkText: values.registerLinkText?.trim(),
    forgotLinkText: values.forgotLinkText?.trim(),
    enablePassword: bit(values.enablePassword),
    enableSmsOtp: bit(values.enableSmsOtp),
    enableEmailOtp: bit(values.enableEmailOtp),
    enablePasskey: bit(values.enablePasskey),
    enableSocial: bit(values.enableSocial),
    enableEnterpriseSso: bit(values.enableEnterpriseSso),
    enableMagicLink: bit(values.enableMagicLink),
    enableCaptcha: bit(values.enableCaptcha),
    defaultMethod: values.defaultMethod,
    methodOrder: values.methodOrder == null ? undefined : values.methodOrder.join(','),
    socialProviders: values.socialProviders,
    registerFields: values.registerFields,
    allowSelfRegister: bit(values.allowSelfRegister),
    registerNeedVerify: bit(values.registerNeedVerify),
    registerAutoActivate: bit(values.registerAutoActivate),
    registerCaptcha: bit(values.registerCaptcha),
    agreementRequired: bit(values.agreementRequired),
    agreementText: values.agreementText?.trim(),
    agreementLinks: values.agreementLinks == null ? undefined : parseJson(values.agreementLinks, []),
    customCss: values.customCss,
    customJs: values.customJs,
    customHtmlTop: values.customHtmlTop,
    customHtmlBottom: values.customHtmlBottom,
    i18nOverrides: values.i18nOverrides == null ? undefined : parseJson(values.i18nOverrides, {}),
    changeNote: values.changeNote?.trim() || undefined,
  };
}

/** 方式键 → 表单中的启用开关字段，键序即后端 METHOD_DEFAULT_ORDER */
const METHOD_SWITCH_FIELDS: Record<string, keyof FormValues> = {
  PASSWORD: 'enablePassword',
  SMS_OTP: 'enableSmsOtp',
  EMAIL_OTP: 'enableEmailOtp',
  PASSKEY: 'enablePasskey',
  SOCIAL: 'enableSocial',
  ENTERPRISE_SSO: 'enableEnterpriseSso',
  MAGIC_LINK: 'enableMagicLink',
};

function isMethodEnabled(values: FormValues, method: string): boolean {
  const field = METHOD_SWITCH_FIELDS[method];
  return field != null && values[field] === true;
}

function enabledMethodKeys(values: FormValues): string[] {
  return METHOD_KEYS.filter((method) => isMethodEnabled(values, method));
}

/** 与 LoginPageService.enabledMethods 同一算法：按 methodOrder 排序，未列出的启用项按默认顺序补在后面 */
function computeEnabledMethods(values: FormValues): string[] {
  const enabled = enabledMethodKeys(values);
  const result: string[] = [];
  (values.methodOrder ?? []).forEach((method) => {
    if (enabled.includes(method) && !result.includes(method)) {
      result.push(method);
    }
  });
  enabled.forEach((method) => {
    if (!result.includes(method)) {
      result.push(method);
    }
  });
  return result;
}

/**
 * 默认方式 / Tab 顺序的候选项：只列已启用的方式。
 *
 * 门户按 enabledMethods 渲染页签，停用的方式即使排在第一位也不会出现；列出全部七种方式
 * 会让管理员选中门户不生效的值。已选中但已停用的旧值追加为禁用项而不是直接移除，
 * 否则下拉显示为空白，无法看出原有取值。
 */
function methodOptions(values: FormValues, selected: string[]): MethodOption[] {
  const enabled = enabledMethodKeys(values);
  const stale = selected.filter((method) => !enabled.includes(method));
  return [
    ...enabled.map((method): MethodOption => ({ value: method, label: METHOD_LABELS[method] ?? method })),
    ...stale.map((method): MethodOption => ({
      value: method,
      label: `${METHOD_LABELS[method] ?? method}（已停用）`,
      disabled: true,
    })),
  ];
}

interface MethodOption {
  value: string;
  label: string;
  disabled?: boolean;
}

/**
 * 关闭某个方式开关时，同步将其从 Tab 顺序与默认方式中移除。
 *
 * 失效值留在表单里会被原样提交，后端只按启用项过滤页签，
 * 导致顺序中存在该方式而门户不渲染对应页签。
 */
function pruneDisabledMethods(changed: Partial<FormValues>, all: FormValues): FormValues {
  const turnedOff = METHOD_KEYS.filter((method) => {
    const field = METHOD_SWITCH_FIELDS[method];
    return field != null && changed[field] !== undefined && all[field] !== true;
  });
  if (turnedOff.length === 0) {
    return all;
  }
  const next: FormValues = { ...all };
  if (all.methodOrder != null) {
    next.methodOrder = all.methodOrder.filter((method) => !turnedOff.includes(method));
  }
  if (all.defaultMethod != null && turnedOff.includes(all.defaultMethod)) {
    next.defaultMethod = NO_DEFAULT_METHOD;
  }
  return next;
}

/** 服务端解析结果里的品牌上下文（Logo / 背景 / 页脚）覆盖控制台当前品牌，其余沿用 */
function brandFromView(config: ResolvedPageConfig | undefined, base: BrandConfig): BrandConfig {
  return {
    ...base,
    platformName: firstText(config?.platformName, base.platformName),
    slogan: firstText(config?.slogan, base.slogan),
    copyrightText: firstText(config?.copyrightText, base.copyrightText),
    logoLightUrl: firstText(config?.logoLightUrl, base.logoLightUrl),
    logoDarkUrl: firstText(config?.logoDarkUrl, base.logoDarkUrl),
    /*
     * 背景的「未配置」有两层回落：空串按未配置处理，取不到时回落到控制台当前品牌。
     * 服务端值是 effectiveLoginBackground 计算的成对值（类型与取值同时生效），
     * 不能在此分别取用，否则会出现背景类型为 IMAGE 而取值为颜色的不一致配置。
     */
    loginBackgroundType: config?.loginBackgroundValue
      ? config.loginBackgroundType
      : firstText(config?.loginBackgroundType, base.loginBackgroundType),
    loginBackgroundValue: firstText(config?.loginBackgroundValue, base.loginBackgroundValue),
    footerLinks: config?.footerLinks?.length ? config.footerLinks : base.footerLinks ?? [],
  };
}

/** 服务端视图 → LoginShell 需要的 LoginPageConfig */
function viewToLoginPage(view: LoginPageView): LoginPageConfig {
  /*
   * 整份快照原样传入，仅移除四个 custom* 字段。
   * 门户会把 customCss 注入到收集口令的页面；在管理员的控制台 DOM 中注入来自数据库的 CSS
   * 风险更高（CSS 可通过 background:url 与 @import 向外发送数据），
   * 因此预览一律不渲染任何 custom*，脚本类的三项门户也不执行。
   */
  const { customCss: _css, customJs: _js, customHtmlTop: _top, customHtmlBottom: _bottom, ...config } = view.config ?? {};
  return {
    tenantId: view.tenantId,
    pageType: view.pageType,
    layout: view.layout,
    config,
    registerFields: view.registerFields ?? [],
    enabledMethods: view.enabledMethods ?? [],
    defaultMethod: view.defaultMethod,
    allowSelfRegister: view.allowSelfRegister,
    configVersion: view.configVersion,
  };
}

/** 预览按 60% 缩放取景；LoginShell 根节点是 minHeight:100vh，超出部分由外层 overflow:hidden 裁剪 */
const PREVIEW_SCALE = 0.6;

/**
 * 缩小渲染的登录门户：复用登录页使用的 LoginShell，版式、Logo、标语、页脚、背景为同一套代码。
 *
 * 外层包一层 ConfigProvider(resolveConsoleTheme(brand, mode))，否则预览中的按钮沿用控制台当前主题，
 * 无法体现品牌色变更。LoginShell 根节点是 minHeight:100vh，因此用 transform 缩放 + overflow:hidden 取景。
 */
function PortalPreview({
  brand,
  page,
  social,
  mode,
  attrSchemas,
  stepText,
  height = 600,
}: {
  brand: BrandConfig;
  page: LoginPageConfig;
  social: SocialButton[];
  mode: ThemeMode;
  attrSchemas: RegisterAttrSchema[];
  /** 找回密码 / 二次验证等步骤页自身的三项文案；外壳版式不属于步骤页 */
  stepText?: LoginPageSnapshot;
  height?: number;
}) {
  // inherit:false —— 断开继承后仅按该品牌（含其选择的内置预设）渲染，不引入控制台的密度层
  const resolved = useMemo(() => resolveConsoleTheme(brand, mode), [brand, mode]);
  const theme = useMemo(() => ({ ...resolved.config, inherit: false as const }), [resolved]);

  return (
    <div style={{ height, overflow: 'hidden', position: 'relative', border: 'var(--nx-line-width, 1px) solid var(--nx-line)' }}>
      {/* 明暗作用域只加在内容层：外框是控制台的分隔线，不随预览变色。
          data-preset 使质感层应用正在编辑的预设，而不是控制台当前预设 */}
      <div
        data-preset={themePresetOf(brand.themePreset)}
        style={{ ...portalThemeScope(mode, resolved.primary, resolved), position: 'absolute', inset: 0, background: 'var(--nx-bg)' }}
      >
        <div
          style={{
            position: 'absolute',
            top: 0,
            left: 0,
            width: `${100 / PREVIEW_SCALE}%`,
            transform: `scale(${PREVIEW_SCALE})`,
            transformOrigin: 'top left',
          }}
        >
          <ConfigProvider theme={theme} {...resolved.props}>
            <LoginShell brand={brand} loginPage={page}>
              <PageBody page={page} social={social} attrSchemas={attrSchemas} stepText={stepText} />
            </LoginShell>
          </ConfigProvider>
        </div>
      </div>
    </div>
  );
}

function defaultSubmitText(pageType: string): string {
  if (pageType === 'REGISTER') {
    return '注册';
  }
  if (pageType === 'FORGOT') {
    return '发送重置链接';
  }
  if (pageType === 'MFA') {
    return '验证';
  }
  if (pageType === 'CONSENT') {
    return '同意并继续';
  }
  return '登录';
}

/** 预览主体：按页面类型渲染门户展示的控件，全部只读，仅登录方式切换可点击 */
function PageBody({
  page,
  social,
  attrSchemas,
  stepText,
}: {
  page: LoginPageConfig;
  social: SocialButton[];
  attrSchemas: RegisterAttrSchema[];
  /**
   * 步骤页（找回密码 / 二次验证）本页配置的三项文案。
   *
   * 门户上这两类页面是登录页内的一个步骤：外壳的版式与顶部标题来自登录页配置，
   * 步骤在 children 中另行渲染一组标题与副标题。预览按该分层渲染，使文案修改的可见范围与门户一致；
   * 不传该值时为登录 / 注册 / 授权三种拥有独立外壳的页面。
   */
  stepText?: LoginPageSnapshot;
}) {
  const config: LoginPageSnapshot = stepText ? { ...(page.config ?? {}), ...stepText } : page.config ?? {};
  const pageType = (page.pageType ?? 'LOGIN').toUpperCase();
  const { token } = antdTheme.useToken();
  // 页签一律使用门户的 resolveMethods：短信 / 邮箱验证码是二段因子（只在二次验证页出现），
  // 社会化登录与企业身份源渲染成按钮行，三者都不进页签。预览多渲染一个页签
  // 即表示门户提供该入口，与实际渲染结果不一致。
  const methods = useMemo(() => resolveMethods(page.enabledMethods), [page.enabledMethods]);
  const [method, setMethod] = useState<LoginMethod>(() => preferredMethod(methods, page.defaultMethod));
  const [channel, setChannel] = useState<'EMAIL' | 'SMS'>('EMAIL');
  const submitText = config.submitButtonText || defaultSubmitText(pageType);
  // 已启用但不会生成页签的方式需逐项列出，否则开关开启而预览无对应项会被判定为缺陷
  const withoutTab = (page.enabledMethods ?? []).filter((item) => !methods.includes(item as LoginMethod));

  useEffect(() => {
    setMethod((current) => (methods.includes(current) ? current : methods[0]));
  }, [methods]);

  if (pageType === 'REGISTER') {
    /*
     * 预览必须使用门户的合并路径，而不是原样渲染 register_fields 列：
     * 表单结构由后端 RegisterService.mergeFields 决定，它恒定写入 username 与 password，
     * 门户在口令之后追加 confirmPassword，最后并入扩展属性 Schema。
     * 全新安装时该列为空，直接渲染会使预览空白而门户显示四个输入框。
     */
    const fields = buildFields(mergeRegisterFields(page.registerFields, attrSchemas), identityTranslate);
    const channels = channelsOf(fields);
    // 与后端同一口径：开关开启且能从字段推出通道。推不出通道时该开关不生效，
    // 预览也不渲染验证码行，否则表示门户提供该控件而实际不提供。
    const needVerify = config.registerNeedVerify === 1 && channels.length > 0;
    const verifyChannel: VerifyChannel = channel === 'SMS' && channels.includes('MOBILE') ? 'MOBILE' : 'EMAIL';
    // 必填但未勾选「注册页展示」的扩展属性：后端仍写入表单，仅记录一条 warn 日志，必须在界面上提示
    const forced = forcedAttributeKeys(attrSchemas);
    const missingPasswordHint = !fields.some((field) => field.name === 'password' && field.placeholder);

    return (
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        {fields.map((field) => (
          <div key={field.name}>
            {/* 星号渲染在文案前面，与 AntD 竖排表单的必填标记位置一致 */}
            <div style={{ fontSize: 14, marginBottom: 4 }}>
              {field.required ? <span style={{ color: token.colorError, marginRight: 4 }}>*</span> : null}
              {field.label}
            </div>
            {controlOf(field, { readOnly: true })}
          </div>
        ))}

        {needVerify ? (
          <Space orientation="vertical" size={10} style={{ width: '100%' }}>
            {channels.length > 1 ? (
              <Segmented
                block
                value={verifyChannel}
                onChange={(value) => setChannel(value === 'MOBILE' ? 'SMS' : 'EMAIL')}
                options={channels.map((item) => ({
                  label: item === 'MOBILE' ? '短信验证码' : '邮箱验证码',
                  value: item,
                }))}
              />
            ) : null}
            <Space.Compact block>
              <Input size="large" className="nx-mono" placeholder="验证码" readOnly />
              <Button size="large">获取验证码</Button>
            </Space.Compact>
          </Space>
        ) : null}

        {/*
         * 「注册后需验证」的隐含后果：账号创建后停在待激活，
         * 是否放行由「核验通过即激活」决定。预览中不说明时，开关切换无可见变化，
         * 而门户会显示「请等待管理员激活」，两者不一致。
         */}
        {needVerify ? (
          <Hint>
            {config.registerAutoActivate === 1
              ? '验证码通过后账号直接置为活跃：注册后可立即登录，无需管理员放行。'
              : '验证码仅证明该邮箱或手机号属于本人，账号仍停在「待激活」：需管理员在「身份管理 → 用户目录」中点击「激活」后才能登录。'
                + '开启下面的「核验通过即激活」可使核验通过后直接登录。'}
          </Hint>
        ) : null}

        {/* 与 CaptchaService.requiredForPage 对 REGISTER 的口径一致：两列任一开启都需校验 */}
        {config.registerCaptcha === 1 || config.enableCaptcha === 1 ? <CaptchaMock /> : null}
        {config.agreementRequired === 1 ? <AgreementLine config={config} /> : null}
        <Button block type="primary" size="large">{submitText}</Button>
        {/*
         * 门户在该列下方还渲染一个「返回登录」链接，文案取自 registerLinkText 列
         * （后端 RegisterService 将其作为 REGISTER 页的次要链接列）。预览同样渲染该链接，
         * 否则修改「返回登录链接文案」无可见变化，无法确认该列的作用范围。
         */}
        <div style={{ borderTop: 'var(--nx-line-width, 1px) solid var(--nx-line)', paddingTop: 14, textAlign: 'center' }}>
          <Button type="link" size="small" style={{ padding: 0, fontSize: 14 }}>
            {config.registerLinkText || '已有账号，返回登录'}
          </Button>
        </div>

        {config.registerNeedVerify === 1 && !needVerify ? (
          <Hint>
            「注册后需验证」已开启，但字段中没有邮箱也没有手机号，门户无法推出核验通道，
            该配置项不生效（验证码行不会出现）。添加一个邮箱字段后生效。
          </Hint>
        ) : null}

        {missingPasswordHint ? (
          <Hint>
            口令框的占位提示在门户上由当前生效口令策略实时生成（「至少 N 位，需包含…」），
            控制台无法获取该策略，预览中退回显示名「口令」。
          </Hint>
        ) : null}

        {forced.length > 0 ? (
          <Hint>
            自定义属性 {forced.join('、')} 为必填但未勾选「注册页展示」，门户仍会强制将其渲染进表单；
            表单未采集该字段时建号必然失败，错误直接返回终端用户。请在「身份管理 → 自定义属性」补勾展示或取消必填。
          </Hint>
        ) : null}
      </Space>
    );
  }

  if (pageType === 'FORGOT') {
    return (
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        {/* 步骤页自带一组标题，渲染在登录页外壳的标题之下，门户为这两个层次 */}
        <div>
          <Typography.Title level={5} style={{ margin: '0 0 6px', fontSize: 17 }}>
            {config.titleText || portalTitleText('FORGOT').fallback}
          </Typography.Title>
          <Typography.Paragraph type="secondary" style={{ fontSize: 13, marginBottom: 18 }}>
            {config.subtitleText || '填写账号后，重置链接将发送至已绑定的邮箱或手机'}
          </Typography.Paragraph>
        </div>
        <Hint>门户用租户配置的邮件或短信通道发送一次性重置链接，响应恒定，不暴露账号是否存在</Hint>
        <Input size="large" placeholder="用户名 / 邮箱" readOnly />
        <Segmented
          block
          value={channel}
          onChange={(value) => setChannel(value === 'SMS' ? 'SMS' : 'EMAIL')}
          options={[
            { label: '邮件', value: 'EMAIL' },
            { label: '短信', value: 'SMS' },
          ]}
        />
        <Button block type="primary" size="large">{submitText}</Button>
      </Space>
    );
  }

  if (pageType === 'MFA') {
    return (
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        <div>
          <Typography.Title level={5} style={{ margin: '0 0 6px', fontSize: 17 }}>
            {config.titleText || portalTitleText('MFA').fallback}
          </Typography.Title>
          <Typography.Paragraph type="secondary" style={{ fontSize: 13, marginBottom: 18 }}>
            {config.subtitleText || '请输入验证码以完成登录'}
          </Typography.Paragraph>
        </div>
        <Hint>二次验证页会列出该账号可用的因子（动态口令 / Passkey / 邮件 / 短信 / 推送），由运行时决定</Hint>
        <Input size="large" placeholder="验证码" maxLength={8} readOnly />
        <Button block type="primary" size="large">{submitText}</Button>
      </Space>
    );
  }

  if (pageType === 'CONSENT') {
    return (
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        <Hint>授权同意页的应用名称、回调地址与权限范围来自运行时 OAuth2 授权请求，这里只预览版式与文案</Hint>
        <div style={{ border: 'var(--nx-line-width, 1px) solid var(--nx-line)', padding: 12 }}>
          <div style={{ fontSize: 12, color: 'var(--nx-muted)' }}>申请获取的权限范围（示例）</div>
          <div className="nx-mono" style={{ marginTop: 6, fontSize: 13 }}>openid profile email</div>
        </div>
        <Button block type="primary" size="large">{submitText}</Button>
        <Button block size="large">拒绝</Button>
      </Space>
    );
  }

  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      {methods.length > 1 ? (
        <Segmented
          block
          value={method}
          onChange={(value) => setMethod(methods.find((item) => item === String(value)) ?? methods[0])}
          options={methods.map((item) => ({ label: METHOD_LABELS[item] ?? item, value: item }))}
        />
      ) : null}

      {method === 'PASSWORD' ? (
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          <Input size="large" placeholder="用户名 / 邮箱 / 手机号" readOnly />
          <Input.Password size="large" placeholder="口令" readOnly />
          <Checkbox defaultChecked>
            <span style={{ fontSize: 13 }}>记住此设备，30 天内免二次验证</span>
          </Checkbox>
          {config.enableCaptcha === 1 ? <CaptchaMock /> : null}
        </Space>
      ) : null}

      {method === 'PASSKEY' ? (
        <Hint>使用本机已注册的 Passkey 或安全密钥免密登录，无需输入账号与口令</Hint>
      ) : null}

      {method === 'MAGIC_LINK' ? (
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          <Input size="large" placeholder="用户名 / 邮箱" readOnly />
          <Hint>门户会发送一次性登录链接，链接只能使用一次</Hint>
        </Space>
      ) : null}

      <Button block type="primary" size="large">{submitText}</Button>

      {social.length > 0 ? <SocialButtons buttons={social} /> : null}

      {config.agreementRequired === 1 ? <AgreementLine config={config} /> : null}

      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12 }}>
        <Button type="link" size="small" style={{ padding: 0 }}>
          {config.forgotLinkText || '找回密码'}
        </Button>
        <Button type="link" size="small" style={{ padding: 0 }}>
          {config.registerLinkText || '注册账号'}
        </Button>
      </div>

      {/*
       * 预览中该链接恒定显示，门户上则不一定：入口由「注册页」的「允许自助注册」决定，
       * 而该列不在当前表单上。不说明时，管理员按预览访问 /login 会找不到注册按钮，
       * 与多渲染页签属于同一类预览与门户不一致问题。
       */}
      <Hint>
        预览恒显示「{config.registerLinkText || '注册账号'}」以便校对文案；门户上是否出现
        由「注册页」的「允许自助注册」决定：全新安装默认开启，
        已保存过注册页配置的租户沿用该配置行的值。
      </Hint>

      {withoutTab.length > 0 ? (
        <Hint>
          已启用但不会有页签：{withoutTab.map((item) => METHOD_LABELS[item] ?? item).join('、')}。
          短信与邮箱验证码是二段因子，只在二次验证页出现；社会化登录与企业身份源渲染成上方的按钮行。
        </Hint>
      ) : null}

      {social.length === 0 ? (
        <Hint>
          未配置第三方按钮时，门户并非不显示，而是回落显示身份联邦中所有开启「登录页展示」的上游；
          如需全部不显示，请在「上游身份提供方」关闭该开关。
        </Hint>
      ) : null}
    </Space>
  );
}

/** 与门户 initialMethod 同一规则：默认方式仅在确实可用时生效，否则取列表首项。 */
function preferredMethod(methods: LoginMethod[], preferred?: string): LoginMethod {
  const wanted = preferred?.trim().toUpperCase();
  return methods.find((item) => item === wanted) ?? methods[0];
}

/**
 * 预览中的协议行复用门户实现 {@code AgreementCheckbox}。
 *
 * <p>同一套渲染规则不得有两份实现：另行实现并把每个链接硬编码成 {@code target="_blank"} 时，
 * 预览中点击链接打开新标签页，而登录页打开弹窗，两者不一致。
 * 复用后预览中点击链接同样弹出沙箱 iframe，地址填写错误（PDF、禁止内嵌的站点）在配置期即显示空白，
 * 无需等到发布后由终端用户发现。</p>
 *
 * <p>勾选状态是预览的本地 state，不写回配置：仅用于展示勾选后的样式。</p>
 */
function AgreementLine({ config }: { config: LoginPageSnapshot }) {
  const [checked, setChecked] = useState(false);
  return (
    <AgreementCheckbox
      text={config.agreementText || '我已阅读并同意相关协议'}
      links={config.agreementLinks}
      checked={checked}
      onChange={setChecked}
    />
  );
}

/**
 * 验证码控件的静态示意。门户实现为 pages/login/CaptchaField，向匿名端点取图。
 * 预览不取真图：表单每次变更均触发取图，会命中 max-issues-per-minute-per-ip 限流并使票据过期。
 * 此处仅复现版式，三个元素均不可交互。
 */
function CaptchaMock() {
  return (
    <div>
      <div style={{ display: 'flex', gap: 8, alignItems: 'stretch' }}>
        <Input size="large" placeholder="图中算式的结果" readOnly style={{ flex: 1 }} />
        <div
          aria-hidden
          style={{
            width: 120,
            flex: 'none',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
            background: 'var(--nx-fill)',
            fontSize: 12,
            color: 'var(--nx-faint)',
          }}
        >
          验证码图片
        </div>
      </div>
      <div style={{ marginTop: 4, textAlign: 'right' }}>
        <Button type="link" size="small" disabled style={{ padding: 0, height: 'auto', fontSize: 12 }}>
          换一张
        </Button>
      </div>
    </div>
  );
}

function SocialButtons({ buttons }: { buttons: SocialButton[] }) {
  return (
    <div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, margin: '4px 0 12px' }}>
        <span style={{ flex: 1, borderTop: 'var(--nx-line-width, 1px) solid var(--nx-line)' }} />
        <span style={{ fontSize: 12, color: 'var(--nx-faint)' }}>或使用第三方身份登录</span>
        <span style={{ flex: 1, borderTop: 'var(--nx-line-width, 1px) solid var(--nx-line)' }} />
      </div>
      <Space orientation="vertical" size={8} style={{ width: '100%' }}>
        {buttons.map((button) => (
          <Button key={button.idpCode ?? button.label} block size="large" icon={socialIcon(button)}>
            {button.label || button.idpCode}
          </Button>
        ))}
      </Space>
    </div>
  );
}

/** 图标只按图片地址或短文本渲染：配置内容一律不当 HTML 注入，避免变成 XSS 载体 */
function socialIcon(button: SocialButton): ReactNode {
  const url = button.logo || button.icon;
  if (url && (url.startsWith('/') || url.startsWith('http://') || url.startsWith('https://'))) {
    return <img src={url} alt="" style={{ width: 16, height: 16, objectFit: 'contain' }} />;
  }
  if (button.icon && button.icon.length <= 4) {
    return <span>{button.icon}</span>;
  }
  return undefined;
}

/**
 * 「下拉选择」的候选项编辑器：AntD 的 tags 选择框，存的是纯文本数组。
 *
 * <p>缺少该栏时控制台配置的下拉没有候选项，而门户对无候选项的 select 会退化成单行输入框，
 * 且整个过程无错误提示。</p>
 *
 * <p>存储 {@code string[]} 而非 {@code {value,label}[]}：注册字段采集用户填写的文本，
 * 显示名与提交值应一致（后端为 ENUM 扩展属性生成的候选项亦如此），维护两列会引入不一致。
 * 后端 {@code RegisterService.optionsOf} 兼容两种形态；历史配置为对象形态时按提交值显示。
 * 提交值是与后端的契约，以显示名覆盖会改变后续注册写入的内容。</p>
 */
function RegisterOptionsField({
  value,
  onChange,
}: {
  value?: RegisterField['options'];
  onChange?: (next: string[]) => void;
}) {
  const tags = (value ?? [])
    .map((item) => {
      if (typeof item === 'string') {
        return item.trim();
      }
      return (item?.value ?? item?.label ?? '').trim();
    })
    .filter((item) => item !== '');

  return (
    <Select
      mode="tags"
      size="small"
      style={{ width: '100%' }}
      value={tags}
      placeholder="输入后回车，一项一个候选值；也可以用逗号分隔一次粘贴多项"
      // 支持整行粘贴「男,女,保密」，中英文逗号与换行均作为分隔符
      tokenSeparators={[',', '，', '\n']}
      // 候选项来自管理员输入，没有预置列表可供选择，箭头与空态会误导为存在遗漏项
      suffix={null}
      notFoundContent={null}
      onChange={(next: string[]) =>
        onChange?.(
          (next ?? [])
            .map((item) => item.trim())
            // 空串候选项不构成有效选择，且会在后端 extras 中留下空值
            .filter((item) => item !== '')
            .filter((item, index, all) => all.indexOf(item) === index),
        )
      }
    />
  );
}

/**
 * 第三方登录按钮编辑器：可选项只来自 GET /available-idps（读 nxi_upstream_idp），不硬编码任何身份源。
 * 数组顺序就是门户上的按钮顺序，sort 由顺序重算，避免手工填出重复值。
 */
function SocialButtonsField({
  value,
  onChange,
  idps,
}: {
  value?: SocialButton[];
  onChange?: (next: SocialButton[]) => void;
  idps: AvailableIdp[];
}) {
  const [pick, setPick] = useState<string | undefined>();
  const rows = value ?? [];
  const used = new Set(rows.map((row) => row.idpCode).filter((code): code is string => Boolean(code)));
  const candidates = idps.filter((item) => item.idpCode != null && !used.has(item.idpCode));

  const emit = (next: SocialButton[]) => {
    onChange?.(next.map((row, index) => ({ ...row, sort: index })));
  };

  const add = () => {
    const source = idps.find((item) => item.idpCode === pick);
    if (!source) {
      return;
    }
    emit([...rows, { idpCode: source.idpCode, label: source.label, icon: source.icon, logo: source.logo, enabled: true }]);
    setPick(undefined);
  };

  const patch = (index: number, next: Partial<SocialButton>) => {
    emit(rows.map((row, position) => (position === index ? { ...row, ...next } : row)));
  };

  const move = (index: number, delta: number) => {
    const target = index + delta;
    if (target < 0 || target >= rows.length) {
      return;
    }
    const next = [...rows];
    const [item] = next.splice(index, 1);
    next.splice(target, 0, item);
    emit(next);
  };

  const columns: TableColumnsType<SocialButton> = [
    {
      title: 'IdP 编码',
      dataIndex: 'idpCode',
      width: 130,
      render: (item: unknown) => <span className="nx-mono">{textOf(item)}</span>,
    },
    {
      title: '按钮文案',
      dataIndex: 'label',
      width: 170,
      render: (item: unknown, record: SocialButton, index: number) => (
        <Input
          size="small"
          value={textOf(item)}
          placeholder={textOf(record.idpCode)}
          onChange={(event) => patch(index, { label: event.target.value })}
        />
      ),
    },
    {
      title: '上游状态',
      key: 'upstream',
      width: 120,
      render: (_item: unknown, record: SocialButton) => {
        const source = idps.find((entry) => entry.idpCode === record.idpCode);
        if (!source) {
          return <ToneTag tone="error">身份源已移除</ToneTag>;
        }
        return source.enabled === false
          ? <ToneTag tone="warning">上游未开启</ToneTag>
          : <ToneTag tone="success">可用</ToneTag>;
      },
    },
    {
      title: '显示',
      dataIndex: 'enabled',
      width: 70,
      render: (item: unknown, _record: SocialButton, index: number) => (
        <Switch
          size="small"
          checked={item !== false}
          onChange={(checked) => patch(index, { enabled: checked })}
        />
      ),
    },
    {
      title: '操作',
      key: 'ops',
      width: 150,
      render: (_item: unknown, _record: SocialButton, index: number) => (
        <Space size={0}>
          <Button
            type="link"
            size="small"
            aria-label="上移登录按钮"
            title="上移登录按钮"
            icon={<ArrowUpOutlined />}
            disabled={index === 0}
            onClick={() => move(index, -1)}
          />
          <Button
            type="link"
            size="small"
            aria-label="下移登录按钮"
            title="下移登录按钮"
            icon={<ArrowDownOutlined />}
            disabled={index === rows.length - 1}
            onClick={() => move(index, 1)}
          />
          <ConfirmAction
            title="移除该身份源按钮？"
            description="仅从本页配置中移除，不会删除身份联邦中的上游 IdP。"
            size="small"
            ariaLabel="移除登录按钮"
            onConfirm={() => emit(rows.filter((_row, position) => position !== index))}
          >
            <DeleteOutlined />
          </ConfirmAction>
        </Space>
      ),
    },
  ];

  return (
    <div>
      <Space style={{ marginBottom: 10 }}>
        <Select
          size="small"
          style={{ width: 260 }}
          placeholder={candidates.length > 0 ? '选择要添加的身份源' : '没有可添加的身份源'}
          disabled={candidates.length === 0}
          value={pick}
          onChange={setPick}
          options={candidates.map((item) => ({
            label: `${item.label ?? '-'}（${item.idpCode ?? '-'}）`,
            value: item.idpCode ?? '',
          }))}
        />
        <Button size="small" icon={<PlusOutlined />} disabled={!pick} onClick={add}>
          添加
        </Button>
      </Space>
      <DataTable<SocialButton>
        size="small"
        rowKey={(record) => record.idpCode ?? ''}
        source={{ records: rows, loading: false, pagination: false }}
        columns={columns}
        locale={{ emptyText: <div className="nx-empty">尚未配置第三方登录按钮</div> }}
      />
    </div>
  );
}

function renderDiffValue(value: unknown): string {
  if (value == null) {
    return '-';
  }
  return typeof value === 'string' ? value : JSON.stringify(value);
}

/**
 * 分节导航占用的高度：约 30px 的条 + 14px 间距。
 *
 * <p>锚点落点与右侧预览的吸顶位置共用该值。两处各写一个数字时，修改导航内边距会导致
 * 跳转后标题被遮挡半行，或预览顶到导航下方。</p>
 */
const SECTION_NAV_OFFSET = 52;

/**
 * 登录页配置：按页面类型（LOGIN/REGISTER/FORGOT/MFA/CONSENT）各自执行草稿 → 预览 → 发布 → 版本 → 回滚。
 *
 * 进入页面时先检查未发布草稿：存在则加载草稿并显式提示，否则管理员会误认为已保存的修改丢失。
 * 发布与回滚都会立即影响所有终端用户，一律二次确认；有未保存修改时禁用发布，
 * 否则管理员会误认为发布的是当前屏幕内容，而实际发布的是上一份草稿。
 */
export default function LoginPagesPage() {
  const { hasPermission } = useSession();
  const { brand, reload: reloadConsoleBrand } = useBrand();
  const { prefs } = usePreferences();
  // 分节导航与实时预览的吸顶位置必须与外壳实际顶栏高度一致，混合单排在窄屏会多出一排
  const narrowHeader = Grid.useBreakpoint().lg === false;
  const [form] = Form.useForm<FormValues>();
  const [modal, modalHolder] = Modal.useModal();
  const navigate = useNavigate();

  const [pageType, setPageType] = useState<PageType>('LOGIN');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [values, setValues] = useState<FormValues>({});
  const [draftVersion, setDraftVersion] = useState<ConfigVersion | null>(null);
  const [updatedAt, setUpdatedAt] = useState<string | undefined>();
  const [assetUrls, setAssetUrls] = useState<Record<number, string>>({});
  const [idps, setIdps] = useState<AvailableIdp[]>([]);
  const [idpsError, setIdpsError] = useState(false);
  /** 主配置读取失败的原因；空表单必须区分「从未配置」与「读取失败」，见下方 Alert */
  const [loadError, setLoadError] = useState<string | null>(null);
  /**
   * 草稿读取失败的原因。此时表单按已发布配置渲染，且「有未发布的修改」提示不会出现，
   * 直接保存会覆盖真实草稿。该情况比主配置读取失败更隐蔽，必须单独提示。
   */
  const [draftError, setDraftError] = useState<string | null>(null);
  const [versionsOpen, setVersionsOpen] = useState(false);
  const [serverOpen, setServerOpen] = useState(false);
  const [serverDraft, setServerDraft] = useState(true);
  const [serverView, setServerView] = useState<LoginPageView | null>(null);
  const [serverLoading, setServerLoading] = useState(false);
  const [snapshot, setSnapshot] = useState<ConfigVersion | null>(null);
  const [leftId, setLeftId] = useState<number | undefined>();
  const [rightId, setRightId] = useState<number | undefined>();
  const [diff, setDiff] = useState<DiffRow[] | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  /**
   * 本租户的扩展属性 Schema。后端 RegisterService.attributeFields 会把 required 或 showOnRegister 的属性
   * 直接并入注册表单，预览不读取它们就会比门户少渲染输入框。
   */
  const [attrSchemas, setAttrSchemas] = useState<RegisterAttrSchema[]>([]);
  /**
   * 扩展属性读取失败的原因。该列属于 attr 模块，仅有品牌权限的管理员会收到 403。
   * 此时预览仍需渲染，但必须说明缺失内容，不得表现为「该租户没有扩展属性」。
   */
  const [attrError, setAttrError] = useState<string | null>(null);
  /**
   * 注册核验通道的就绪情况。undefined = 未探测或探测失败（403），false = 已确认未配置，true = 已配置。
   * 三态必须分开：将「无权限查看邮件配置」表述为「未配置邮件」会指向并不存在的配置疏失。
   */
  const [channelReady, setChannelReady] = useState<{ mail?: boolean; sms?: boolean }>({});
  const [referenceOpen, setReferenceOpen] = useState(false);

  /**
   * 注册字段名的候选清单。字段名下拉框与「字段参考」的落点表读取同一份，
   * 避免两处分别请求后端导致抽屉中的候选与下拉框不一致。
   *
   * 挂在页面层而不是各行的下拉框内，使「不在候选清单里」告警也能读取该清单：
   * 清单加载中或未取到时不得提示，否则各行会被误报为过期配置。
   * 切换到 LOGIN 等页面类型时该 GET 请求的结果不被使用，但接口仅返回字段名与中文名、体积为几 KB，
   * 因此无需为此拆分一个仅在注册页挂载的子组件。
   */
  const {
    options: registerFieldOptions,
    loading: registerFieldsLoading,
    error: registerFieldError,
    reload: reloadRegisterFields,
  } = useIamFields(IamFieldUsage.register);

  const canWrite = hasPermission('login-page:write');
  const canPublish = hasPermission('login-page:publish');

  const versions = usePagedTable<ConfigVersion>(
    (query) => get<PageResult<ConfigVersion>>(`/api/v1/login-pages/${pageType}/versions`, query),
    { manual: true, pageSize: 10 },
  );
  const reloadVersions = versions.reload;

  const registerAssetUrl = useCallback((id: number, url?: string) => {
    if (url) {
      setAssetUrls((previous) => ({ ...previous, [id]: url }));
    }
  }, []);

  const resolveUrl = useCallback(
    (assetId?: number | null) => (assetId == null ? undefined : assetUrls[assetId]),
    [assetUrls],
  );

  /** 已发布配置与最新草稿一并获取：草稿优先作为表单初值，同时用版本号提示「有未发布的修改」 */
  const load = useCallback(async (type: PageType) => {
    setLoading(true);
    setLoadError(null);
    setDraftError(null);
    try {
      // 草稿与版本号是附属信息，各自处理失败：三个请求共用下方 catch 时，
      // 草稿接口失败会使 Promise.all 整体 reject，而 silent 抑制错误提示，
      // 管理员只看到空表单，会误认为该类页面从未配置。
      const [entity, draft, latest] = await Promise.all([
        get<LoginPageEntity>(`/api/v1/login-pages/${type}`),
        get<LoginPageEntity | null>(`/api/v1/login-pages/${type}/draft/latest`, undefined, { silent: true }).catch(
          (error: unknown) => {
            setDraftError(reasonOf(error));
            return null;
          },
        ),
        get<PageResult<ConfigVersion>>(
          `/api/v1/login-pages/${type}/versions`,
          { pageNum: 1, pageSize: 1 },
          { silent: true },
        ).catch(() => null),
      ]);
      const next = toFormValues(draft ?? entity ?? {});
      form.resetFields();
      form.setFieldsValue(next);
      setValues(next);
      setDirty(false);
      setDraftVersion(draft == null ? null : (latest?.records?.[0] ?? null));
      setUpdatedAt(textOf(entity?.updatedAt));
      setLeftId(undefined);
      setRightId(undefined);
      setDiff(null);
      // 已发布视图包含 splitImageUrl，用于将资源 ID 映射为可显示的地址（草稿视图不解析资源）
      const view = await get<LoginPageView>(`/api/v1/login-pages/${type}/preview`, { draft: false }, { silent: true })
        .catch(() => null);
      const splitId = numberOf(view?.config?.splitImageAssetId);
      const splitUrl = textOf(view?.config?.splitImageUrl);
      setAssetUrls(splitId != null && splitUrl ? { [splitId]: splitUrl } : {});
    } catch (error) {
      // 主配置读取失败时表单为空，必须在页面上说明原因并提供重试入口
      setLoadError(reasonOf(error));
    } finally {
      setLoading(false);
    }
  }, [form]);

  useEffect(() => {
    void load(pageType);
  }, [pageType, load]);

  const loadIdps = useCallback(async () => {
    try {
      const list = await get<AvailableIdp[]>('/api/v1/login-pages/available-idps', undefined, { silent: true });
      setIdps(list ?? []);
      setIdpsError(false);
    } catch {
      setIdps([]);
      setIdpsError(true);
    }
  }, []);

  useEffect(() => {
    void loadIdps();
  }, [loadIdps]);

  /**
   * 扩展属性 Schema 与核验通道就绪情况，仅在注册页获取。
   *
   * 两者都是预览渲染的输入而不是本页的配置项，因此一律 silent 并各自处理失败：
   * /api/v1/user-attr-schemas 属于 attr 模块、/api/v1/mail-configs 属于 mail 模块，
   * 仅有品牌权限的管理员会收到 403。弹出「无权限」错误提示对该表单无帮助，
   * 但也不能表现为读取成功：预览缺少输入框而不说明原因会被判定为缺陷。
   */
  useEffect(() => {
    if (pageType !== 'REGISTER') {
      return;
    }
    get<RegisterAttrSchema[]>('/api/v1/user-attr-schemas', undefined, { silent: true })
      .then((list) => {
        setAttrSchemas(list ?? []);
        setAttrError(null);
      })
      .catch((error: unknown) => {
        setAttrSchemas([]);
        setAttrError(reasonOf(error));
      });
    const probe = (url: string) =>
      get<Record<string, unknown> | null>(url, undefined, { silent: true })
        .then((config) => config != null)
        // 探测失败时保留 undefined；表述为「未配置」会指向可能并不存在的配置疏失
        .catch(() => undefined);
    void Promise.all([probe('/api/v1/mail-configs/default'), probe('/api/v1/sms-configs/default')])
      .then(([mail, sms]) => setChannelReady({ mail, sms }));
  }, [pageType]);

  /**
   * 写入 registerFields 的唯一入口。
   *
   * {@code setFieldsValue} 不触发 onValuesChange，而实时预览、字段计数、「有未保存的修改」均读取
   * values 镜像。不手动同步时界面仍显示旧字段，管理员会误认为按钮未生效。
   */
  const applyRegisterFields = useCallback(
    (next: RegisterField[], notice: string) => {
      form.setFieldsValue({ registerFields: next });
      setValues((previous) => ({ ...previous, registerFields: next }));
      setDirty(true);
      toastSuccess(notice);
    },
    [form],
  );

  /**
   * 填入出厂默认字段。
   *
   * 默认值取自后端而不是在前端复制字面量：后端出厂默认变更而前端未同步时，
   * 该按钮填入的字段与全新安装得到的字段不一致，且该差异难以发现。
   * 已存在配置行的租户不会执行 defaults()，因此该按钮是其获取出厂默认的唯一路径。
   */
  const fillDefaultFields = useCallback(async () => {
    let list: RegisterField[];
    try {
      const fields = await get<RegisterField[]>('/api/v1/login-pages/default-register-fields');
      list = normalizeRegisterFields(fields ?? []);
    } catch {
      // 拦截器已提示
      return;
    }
    const apply = () => applyRegisterFields(list, `已填入 ${list.length} 个出厂默认字段，保存并发布后生效`);
    const current = values.registerFields ?? [];
    if (current.length === 0) {
      apply();
      return;
    }
    // 整表替换而不是合并：合并时同名字段的生效结果取决于顺序，
    // 因此在执行前明确提示将覆盖的现有字段数量
    modal.confirm({
      title: '用出厂默认字段替换现有的注册字段？',
      content: `当前已配置 ${current.length} 个字段，将被替换为 ${list.length} 个出厂默认字段。`
        + '该操作仅修改表单，未点击「保存草稿」时不会落库。',
      okText: '替换',
      cancelText: '取消',
      onOk: apply,
    });
  }, [applyRegisterFields, modal, values.registerFields]);

  /** 从「字段参考」追加一个常见字段。已配置的字段不提供按钮，因此此处无需判重。 */
  const appendPreset = useCallback(
    (preset: RegisterField) => {
      const current = values.registerFields ?? [];
      applyRegisterFields(
        [...current, { ...preset }],
        `已追加「${preset.label ?? preset.name}」，可继续调整显示名与占位提示；保存并发布后生效`,
      );
    },
    [applyRegisterFields, values.registerFields],
  );

  // 有未保存修改时拦截浏览器级离开操作（刷新、关闭标签页）
  useEffect(() => {
    if (!dirty) {
      return;
    }
    const handler = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', handler);
    return () => window.removeEventListener('beforeunload', handler);
  }, [dirty]);

  useEffect(() => {
    if (!serverOpen) {
      return;
    }
    setServerLoading(true);
    get<LoginPageView>(`/api/v1/login-pages/${pageType}/preview`, { draft: serverDraft })
      .then((view) => setServerView(view ?? null))
      .catch(() => setServerView(null))
      .finally(() => setServerLoading(false));
  }, [serverOpen, serverDraft, pageType]);

  // 用 resetQuery 而不是 reload：切换页面类型后重新打开需回到第 1 页，实际请求由 usePagedTable 发出。
  // 依赖里不放 reloadVersions/resetQuery：前者的引用随页码变化，加入后每次翻页会发出两次请求
  useEffect(() => {
    if (versionsOpen) {
      versions.resetQuery();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [versionsOpen, pageType]);

  const enabledMethods = useMemo(() => computeEnabledMethods(values), [values]);

  /*
   * 预览的明暗基调取自品牌 colorScheme，而不是操作员在控制台选择的值：
   * 预览展示的是终端用户访问门户时的画面，首次访问者使用品牌基调。
   */
  const previewMode = useMemo(() => themeModeOf(brand.colorScheme), [brand.colorScheme]);

  /*
   * 找回密码与二次验证在门户侧无独立外壳，是登录页内的步骤：LoginPage.tsx 恒以
   * pageType="LOGIN" 渲染 LoginShell，ForgotPasswordStep / MfaStep 为其 children。
   * 故这两种页面类型下本页仅主标题、副标题与提交按钮文案生效（含多语言覆盖），
   * 版式、分栏、元素开关与 customCss 均由登录页配置决定。
   * 预览须按该分层渲染，外壳取已发布的登录页配置，否则分栏比例的修改在预览中可见而在门户侧无效。
   */
  const isStepPage = pageType === 'FORGOT' || pageType === 'MFA';
  const { options: loginOptions } = useLoginPage('LOGIN');
  const stepShell = useMemo(() => (isStepPage ? loginOptions?.loginPage : undefined), [isStepPage, loginOptions]);

  // 门户的 UpstreamButtons 不读取 enableSocial：按钮是否存在只由该列表决定，列表为空时回落
  // 上游身份源中所有开启「登录页展示」的记录。预览按该开关隐藏按钮会使渲染结果少于门户
  const activeSocial = useMemo(
    () => (values.socialProviders ?? []).filter((item) => item.idpCode && item.enabled !== false),
    [values],
  );

  const methodOrderChoices = useMemo(
    () => methodOptions(values, values.methodOrder ?? []),
    [values],
  );

  /**
   * 门户在注册页上实际渲染的字段：配置字段 + 恒定写入的 username / password / confirmPassword
   * + 自动并入的自定义属性。预览、字段计数、核验通道与告警全部读取该结果，避免各处口径不一。
   */
  const previewFields = useMemo(
    () => buildFields(mergeRegisterFields(values.registerFields, attrSchemas), identityTranslate),
    [values.registerFields, attrSchemas],
  );

  /**
   * 注册表单会推出的核验通道，口径与后端 {@code RegisterService.verifyChannelsOf} 一致：
   * 字段名为 email 或类型为 email → EMAIL，字段名为 mobile / phone 或类型为 mobile → MOBILE。
   */
  const registerChannels = useMemo(() => channelsOf(previewFields), [previewFields]);

  /** 后端 {@code RegisterService.attributeFields} 并入注册表单的自定义属性，类型已按 Schema 归一。 */
  const attrOnForm = useMemo(() => attributeFields(attrSchemas), [attrSchemas]);

  /**
   * 必填但未勾选「注册页展示」的属性键。后端仍将其写入表单，仅记录一条 warn 日志。
   * 日志不构成有效提示，因此必须在界面上说明，否则管理员只能看到预览比配置多出输入框。
   */
  const forcedAttrs = useMemo(() => forcedAttributeKeys(attrSchemas), [attrSchemas]);

  /**
   * 已被占用的字段名（配置字段 + 自定义属性），一律小写比对。
   * 「追加」按钮据此变为「已存在」标签：追加结果必然被 Schema 覆盖，属于无效操作。
   */
  const takenFieldNames = useMemo(() => {
    const names = new Set<string>();
    (values.registerFields ?? []).forEach((field) => {
      const name = (field?.name ?? '').trim().toLowerCase();
      if (name) {
        names.add(name);
      }
    });
    attrSchemas.forEach((schema) => {
      const key = (schema?.fieldKey ?? '').trim().toLowerCase();
      if (key) {
        names.add(key);
      }
    });
    return names;
  }, [values.registerFields, attrSchemas]);

  /**
   * 候选清单按值的最终写入位置分为两类，「字段参考」的落点说明与计数均读取该分类。
   *
   * 分类由字段目录给出而不是在此定义：{@code custom} 为 true 表示租户自定义的扩展属性
   * （值写入 {@code nxi_user.attributes}），false 表示 {@code nxi_user} 的资料列。
   * {@code RegisterService.splitExtras} 还有第三种写入位置：名字不在候选清单里时值仅写入
   * {@code extra.registration.fields} 注册快照。下拉框刻意不提供该类，仅在说明中列明。
   */
  const registerFieldLanding = useMemo(
    () => ({
      columns: registerFieldOptions.filter((option) => !option.custom),
      attributes: registerFieldOptions.filter((option) => option.custom),
    }),
    [registerFieldOptions],
  );

  /** 清单可用时才显示计数：加载中或读取失败时显示「0 个」会被理解为该租户没有可配字段。 */
  const countOf = (list: IamFieldOption[]) =>
    registerFieldsLoading || registerFieldError ? '' : `（${list.length} 个）`;

  /**
   * 「注册后需验证」是否实际生效。
   *
   * 后端 needVerify 的判定是「开关开启 且 通道非空」，而验证码发送失败只记录一条 warn 日志
   * （RegisterService.deliverQuietly），门户仍提示「验证码已发送」。没有可用通道时，
   * 按钮可点击且提示成功，但验证码不会送达，注册无法完成且不产生错误提示。
   * 因此必须在配置期提示该风险。
   */
  const verifyWarning = useMemo(() => {
    if (values.registerNeedVerify !== true) {
      /*
       * 仅开启「核验通过即激活」而未开启核验时，该配置项静默无效。
       * 实际行为与预期相反：不需要审批，账号创建后即为活跃态。
       * 与下面两条同一口径：不生效的开关必须在界面上标明。
       */
      return values.registerAutoActivate === true
        ? '「核验通过即激活」已开启，但「注册后需验证」未开启：不核验时账号创建后即为活跃态，该配置项不起作用。'
        : null;
    }
    if (registerChannels.length === 0) {
      return '「注册后需验证」已开启，但字段中既没有邮箱也没有手机号，门户无法推出核验通道，'
        + '该配置项不会生效：验证码行不出现，注册也不会被核验。添加一个类型为「邮箱」的字段后生效。';
    }
    const missing = [
      registerChannels.includes('EMAIL') && channelReady.mail === false ? '邮件' : null,
      registerChannels.includes('MOBILE') && channelReady.sms === false ? '短信' : null,
    ].filter((item): item is string => item !== null);
    if (missing.length === 0) {
      return null;
    }
    return `「注册后需验证」需经${missing.join('、')}发送验证码，但当前租户没有启用的默认${missing.join('、')}通道。`
      + `门户仍会受理「获取验证码」并提示成功（发送失败只记录一条 warn 日志），用户收不到验证码，注册无法完成。`
      + `请在「通知与集成 → ${missing.join('」或「')}通道」配置并启用后再发布。`;
  }, [values.registerNeedVerify, values.registerAutoActivate, registerChannels, channelReady]);

  const defaultMethodChoices = useMemo(
    () => [
      { value: NO_DEFAULT_METHOD, label: '跟随排序中的第一个方式' },
      ...methodOptions(values, values.defaultMethod ? [values.defaultMethod] : []),
    ],
    [values],
  );

  const methodOrderPlaceholder = enabledMethodKeys(values).length === 0
    ? '开启上方的方式开关后此处才有可选项'
    : '按点选先后排列，未列出的启用方式按默认顺序补在后面';

  /** 由表单值构造的预览 config；开关、文案、注册控件的取值全部由其驱动 */
  const previewPage = useMemo<LoginPageConfig>(() => {
    const formConfig: LoginPageSnapshot = {
      splitRatio: values.splitRatio ?? undefined,
      splitImageUrl: resolveUrl(values.splitImageAssetId),
      showLogo: bit(values.showLogo),
      showSlogan: bit(values.showSlogan),
      showBackground: bit(values.showBackground),
      showLanguageSwitch: bit(values.showLanguageSwitch),
      showThemeSwitch: bit(values.showThemeSwitch),
      showFooter: bit(values.showFooter),
      titleText: values.titleText,
      subtitleText: values.subtitleText,
      submitButtonText: values.submitButtonText,
      registerLinkText: values.registerLinkText,
      forgotLinkText: values.forgotLinkText,
      enableCaptcha: bit(values.enableCaptcha),
      /*
       * 注册页的三个开关必须一并下发：预览中「验证码图片」与「验证码 + 获取验证码」两行
       * 分别由前两个决定，第三个决定预览下方关于账号后续状态的提示文案。
       * 遗漏时切换开关在预览中无可见变化，无法确认该配置项的作用。
       */
      registerNeedVerify: bit(values.registerNeedVerify),
      registerAutoActivate: bit(values.registerAutoActivate),
      registerCaptcha: bit(values.registerCaptcha),
      agreementRequired: bit(values.agreementRequired),
      agreementText: values.agreementText,
      agreementLinks: listOf<FooterLink>(values.agreementLinks),
      mobileOptimized: bit(values.mobileOptimized),
    };
    const tail: LoginPageConfig = {
      pageType,
      registerFields: values.registerFields ?? [],
      enabledMethods,
      // 空串表示「不设默认方式」，由门户回落到首项；固定写 PASSWORD 会使预览与门户选中的页签不一致
      defaultMethod: values.defaultMethod || undefined,
      allowSelfRegister: values.allowSelfRegister === true,
    };
    /*
     * 步骤页的外壳一律使用已发布的登录页配置；该配置尚未取到时回落居中卡片，
     * 而不是回落本页表单：表单中的版式与开关在这两种类型下不会下发到门户。
     */
    if (stepShell) {
      return { ...tail, layout: stepShell.layout ?? 'CENTER_CARD', config: stepShell.config ?? {} };
    }
    return { ...tail, layout: values.layout, config: formConfig };
  }, [pageType, values, enabledMethods, resolveUrl, stepShell]);

  /** 切换页面类型前先确认未保存的修改，避免管理员误认为草稿随页面类型一并切换 */
  const switchType = (next: PageType) => {
    if (next === pageType) {
      return;
    }
    if (!dirty) {
      setPageType(next);
      return;
    }
    modal.confirm({
      title: '放弃当前未保存的修改？',
      content: `${PAGE_TYPE_LABELS[pageType]}还有未保存的修改，切换页面类型会丢失这些修改（已保存的草稿不受影响）。`,
      okText: '放弃并切换',
      cancelText: '留在本页',
      onOk: () => setPageType(next),
    });
  };

  const saveDraft = async () => {
    const valid = await form.validateFields().catch(() => null);
    if (!valid) {
      return;
    }
    setSaving(true);
    try {
      const created = await post<ConfigVersion>('/api/v1/login-pages/draft', toPayload(pageType, valid));
      toastSuccess(`${PAGE_TYPE_LABELS[pageType]}草稿已保存为 v${created?.version ?? '?'}`);
      await load(pageType);
      await reloadVersions();
    } catch {
      // 拦截器已提示
    } finally {
      setSaving(false);
    }
  };

  const publish = async () => {
    try {
      await post<LoginPageEntity>(`/api/v1/login-pages/${pageType}/publish`, {});
      toastSuccess(`${PAGE_TYPE_LABELS[pageType]}已发布，终端用户立即生效`);
      await reloadConsoleBrand();
      await load(pageType);
      await reloadVersions();
    } catch {
      // 拦截器已提示
    }
  };

  const rollback = async (version: number) => {
    try {
      await post<LoginPageEntity>(`/api/v1/login-pages/${pageType}/rollback`, { version });
      toastSuccess(`已回滚到 v${version}`);
      await reloadConsoleBrand();
      await load(pageType);
      await reloadVersions();
    } catch {
      // 拦截器已提示
    }
  };

  const loadDiff = async () => {
    if (leftId == null || rightId == null) {
      return;
    }
    setDiffLoading(true);
    try {
      setDiff(await get<DiffRow[]>('/api/v1/login-pages/diff', { leftVersionId: leftId, rightVersionId: rightId }));
    } catch {
      setDiff(null);
    } finally {
      setDiffLoading(false);
    }
  };

  const versionColumns: TableColumnsType<ConfigVersion> = [
    { title: '版本', dataIndex: 'version', width: 80, render: (value: unknown) => `v${String(value)}` },
    {
      title: '状态',
      dataIndex: 'state',
      width: 90,
      render: (value: unknown) => <StatusTag value={textOf(value)} map={VERSION_STATE_MAP} />,
    },
    {
      title: '说明',
      dataIndex: 'changeNote',
      width: 180,
      render: (value: unknown) => textOf(value) ?? <span className="nx-faint">-</span>,
    },
    { title: '创建时间', dataIndex: 'createdAt', width: 170, render: (value: unknown) => formatTime(textOf(value)) },
    { title: '创建人', dataIndex: 'createdBy', width: 110 },
    {
      title: '发布时间',
      dataIndex: 'publishedAt',
      width: 170,
      render: (value: unknown) => (value ? formatTime(textOf(value)) : <span className="nx-faint">-</span>),
    },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 150,
      render: (_value: unknown, record: ConfigVersion) => (
        <Space size={2}>
          <Button type="link" size="small" onClick={() => setSnapshot(record)}>
            快照
          </Button>
          {/* 回滚在后端即「把旧版本重新发布」，鉴权使用 login-page:write 而不是 login-page:publish */}
          {canWrite ? (
            <ConfirmAction
              title={`回滚到 v${record.version}？`}
              description="回滚即把该版本重新发布，所有终端用户会立即切换到该登录页配置。"
              type="link"
              size="small"
              onConfirm={() => rollback(record.version)}
            >
              回滚
            </ConfirmAction>
          ) : null}
        </Space>
      ),
    },
  ];

  const diffColumns: TableColumnsType<DiffRow> = [
    {
      title: '字段',
      dataIndex: 'field',
      width: 170,
      render: (value: unknown) => <span className="nx-mono">{textOf(value)}</span>,
    },
    {
      title: '变更',
      dataIndex: 'changeType',
      width: 90,
      render: (value: unknown) => <StatusTag value={textOf(value)} map={DIFF_TYPE_MAP} />,
    },
    {
      title: '左侧版本',
      dataIndex: 'left',
      render: (value: unknown) => (
        <span className="nx-mono" style={{ wordBreak: 'break-all' }}>{renderDiffValue(value)}</span>
      ),
    },
    {
      title: '右侧版本',
      dataIndex: 'right',
      render: (value: unknown) => (
        <span className="nx-mono" style={{ wordBreak: 'break-all' }}>{renderDiffValue(value)}</span>
      ),
    },
  ];

  const versionOptions = versions.records.map((item) => ({
    label: `v${item.version} · ${VERSION_STATE_MAP[item.state ?? '']?.text ?? item.state ?? '-'}`,
    value: item.id,
  }));

  const isLogin = pageType === 'LOGIN';
  const isRegister = pageType === 'REGISTER';

  /*
   * 分节导航只列**该页面类型实际存在**的区块。
   *
   * 五种类型共用一个表单，但登录方式只属于登录页、注册字段只属于注册页、找回密码与 MFA
   * 没有版式区块。恒定渲染八条链接会使跳转落点为空白，比不提供导航更易造成误解。
   */
  const sectionLinks = [
    { key: 'lp-brand', title: '品牌回显', on: true },
    { key: 'lp-layout', title: '版式', on: !isStepPage },
    { key: 'lp-copy', title: '文案', on: true },
    { key: 'lp-methods', title: '登录方式', on: isLogin },
    { key: 'lp-social', title: '第三方', on: isLogin },
    { key: 'lp-fields', title: '注册字段', on: isRegister },
    { key: 'lp-agreement', title: '协议', on: isLogin || isRegister },
    { key: 'lp-advanced', title: '高级', on: true },
    { key: 'lp-preview', title: '预览', on: true },
  ]
    .filter((item) => item.on)
    .map((item) => ({ key: item.key, href: `#${item.key}`, title: item.title }));

  return (
    <PageContainer
      title="登录页配置"
      description="按页面类型分别配置版式、文案、登录方式、第三方按钮与注册字段。修改先落草稿，发布后终端用户立即生效。"
      extra={
        <Hint>
          {draftVersion
            ? `未发布草稿 v${draftVersion.version}`
            : updatedAt
              ? `已发布配置更新于 ${formatTime(updatedAt)}`
              : '尚未发布过配置'}
        </Hint>
      }
    >
      {modalHolder}

      <Toolbar>
        <Segmented value={pageType} onChange={switchType} options={PAGE_TYPE_OPTIONS} />
        <div style={{ flex: 1 }} />
        <Hint>五种页面类型各自独立保存与发布</Hint>
      </Toolbar>

      {loadError ? (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 12 }}
          title={`${PAGE_TYPE_LABELS[pageType]}配置读取失败`}
          description={`${loadError}。下方表单为空，不代表该页面从未配置过。请重试后再判断，不要在读取失败的状态下保存，否则会以空表单覆盖线上配置。`}
          action={
            <Button size="small" danger onClick={() => void load(pageType)}>
              重试
            </Button>
          }
        />
      ) : null}
      {!loadError && draftError ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          title="草稿读取失败，当前表单是已发布版本"
          description={`${draftError}。若该页面存在未发布的草稿，此处不会显示，「有未发布的修改」提示也不会出现；此时保存会以已发布版本为基础新建草稿，原草稿的改动将被忽略。建议先重试确认。`}
          action={
            <Button size="small" onClick={() => void load(pageType)}>
              重试
            </Button>
          }
        />
      ) : null}

      {draftVersion ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          title={`${PAGE_TYPE_LABELS[pageType]}当前加载的是未发布的草稿 v${draftVersion.version}`}
          description={`草稿由 ${draftVersion.createdBy ?? '未知用户'} 于 ${formatTime(draftVersion.createdAt)} 保存${draftVersion.changeNote ? `，说明：${draftVersion.changeNote}` : ''}。终端用户看到的仍是上一个已发布版本，发布后才会切换。`}
        />
      ) : null}
      {dirty ? (
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 12 }}
          title="有未保存的修改"
          description="右侧预览已按当前表单值实时渲染。离开本页前请先保存草稿，否则这些修改会丢失。"
        />
      ) : null}

      <Toolbar>
        <Button type="primary" loading={saving} disabled={!canWrite || !dirty} onClick={() => void saveDraft()}>
          保存草稿
        </Button>
        {dirty ? (
          <ConfirmAction
            title="放弃当前未保存的修改？"
            description="表单会回到最近一次保存的草稿（没有草稿时回到已发布配置）。"
            danger={false}
            type="default"
            size="medium"
            onConfirm={() => load(pageType)}
          >
            放弃修改
          </ConfirmAction>
        ) : null}
        <ConfirmAction
          title={`发布${PAGE_TYPE_LABELS[pageType]}草稿？`}
          description={
            draftVersion
              ? `将把 v${draftVersion.version} 立即发布给所有终端用户，登录门户随即使用新配置。`
              : '没有可发布的草稿，请先保存草稿。'
          }
          danger={false}
          type="default"
          size="medium"
          disabled={!canPublish || !draftVersion || dirty}
          okText="确认发布"
          onConfirm={publish}
        >
          发布
        </ConfirmAction>
        <Button onClick={() => setServerOpen(true)}>服务端解析</Button>
        <Button onClick={() => setVersionsOpen(true)}>版本历史</Button>
        {!canWrite ? <Hint>只读：没有 login-page:write 权限</Hint> : null}
      </Toolbar>

      {/*
        分节导航吸顶在顶栏下方。

        该页最长时八个区块累计三千多像素，修改一句文案需先滚过版式、十二个开关和
        整张注册字段表。Anchor 将当前位置与跳转目标常驻显示为一行。

        offsetTop 跟随偏好：关闭顶栏吸顶后整页一起滚动，保留 52px 会在导航上方
        形成无法填充的空白。targetOffset 额外加导航自身高度，避免落点被导航遮挡。

        replace：Anchor 默认把 #id pushState 进历史，点击八次后需按八次返回才能离开本页。
      */}
      <div
        className="nx-section-nav"
        style={{ top: prefs.fixedHeader ? headerTotalHeight(prefs, narrowHeader) : 0 }}
      >
        <Anchor
          direction="horizontal"
          affix={false}
          replace
          targetOffset={(prefs.fixedHeader ? headerTotalHeight(prefs, narrowHeader) : 0) + SECTION_NAV_OFFSET}
          /*
           * 页面顶部到第一个区块之间还有标题、两条工具栏和若干提示，首屏内没有任何
           * 区块越过判定线，antd 此时无法计算当前锚点，墨水线宽度为 0。
           * 滚动到最上方时当前位置即第一节，因此回落到第一节。
           */
          getCurrentAnchor={(active) => active || sectionLinks[0]?.href || ''}
          items={sectionLinks}
        />
      </div>

      <Row gutter={16}>
        <Col xs={24} xl={14}>
          <Form
            form={form}
            layout="vertical"
            disabled={loading || !canWrite}
            onValuesChange={(changed: Partial<FormValues>, all: FormValues) => {
              // 关闭某个方式的开关时，同步将其从 Tab 顺序与默认方式中移除，
              // 否则失效值会被原样提交，界面显示该方式而门户不渲染页签
              const next = pruneDisabledMethods(changed, all);
              if (next !== all) {
                form.setFieldsValue(next);
              }
              setValues(next);
              setDirty(true);
            }}
          >
            <SectionPanel
              id="lp-brand"
              title="品牌配置回显（只读）"
              description="平台名称、标语、Logo、登录背景、版权与页脚链接不在登录页配置表内，此处不可修改：登录页仅保存显隐开关，内容一律取自品牌配置"
              extra={
                <Typography.Link style={{ fontSize: 12 }} onClick={() => navigate('/brand/settings')}>
                  去品牌配置修改
                </Typography.Link>
              }
            >
              <KeyValue
                columns={2}
                items={[
                  { label: '平台名称', value: brand.platformName || <span className="nx-faint">未配置</span> },
                  { label: '标语', value: brand.slogan || <span className="nx-faint">未配置</span> },
                  { label: 'Logo（亮色）', value: brand.logoLightUrl ? '已配置' : <span className="nx-faint">未配置</span> },
                  { label: 'Logo（暗色）', value: brand.logoDarkUrl ? '已配置' : <span className="nx-faint">未配置</span> },
                  {
                    label: '登录背景',
                    value: `${brand.loginBackgroundType || 'COLOR'} · ${brand.loginBackgroundValue || '无取值'}`,
                  },
                  { label: '配色方案', value: brand.colorScheme || 'LIGHT' },
                  { label: '版权与备案', value: brand.copyrightText || <span className="nx-faint">未配置</span> },
                  { label: '页脚链接', value: `${(brand.footerLinks ?? []).length} 条` },
                ]}
              />
              {/*<div style={{ marginTop: 8 }}>*/}
              {/*  <Hint>*/}
              {/*    下方开关仅控制显隐：背景、Logo 与标语的内容全部在品牌配置中维护。*/}
              {/*    两者不一致时以品牌配置为准，登录页配置表未存储这些列。*/}
              {/*  </Hint>*/}
              {/*</div>*/}
            </SectionPanel>

            {isStepPage ? (
              <Alert
                type="info"
                showIcon
                style={{ marginBottom: 14 }}
                title={`${PAGE_TYPE_LABELS[pageType]}没有独立的版式与元素开关`}
                description="门户上该页面是登录页内的一个步骤：版式、分栏、Logo / 标语 / 页脚 / 背景的显隐、语言与明暗切换、移动端优化全部由「登录页」配置决定，在此修改不会下发。因此这里仅保留实际生效的主标题、副标题与提交按钮三项文案（以及多语言覆盖）。"
              />
            ) : (
              <SectionPanel id="lp-layout" title="版式与元素" description="仅控制版式与各元素显隐；背景内容与 Logo 见上方「品牌配置回显」">
                <Row gutter={16}>
                  <Col span={8}>
                    <Form.Item name="layout" label="版式">
                      <Select options={LAYOUT_OPTIONS} />
                    </Form.Item>
                  </Col>
                  <Col span={8}>
                    <Form.Item name="splitRatio" label="分栏宽度" tooltip="仅左右分栏版式生效，取值 20-80">
                      <InputNumber min={20} max={80} suffix="%" style={{ width: '100%' }} />
                    </Form.Item>
                  </Col>
                  <Col span={8}>
                    <Form.Item name="splitImageAssetId" label="分栏图片">
                      <AssetImageUpload
                        purpose="LOGIN_SPLIT_IMAGE"
                        spec={IMAGE_SPECS.SPLIT_IMAGE}
                        objectFit="cover"
                        canUpload={hasPermission('asset:write')}
                        url={resolveUrl(values.splitImageAssetId)}
                        onUploaded={registerAssetUrl}
                      />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item name="showLogo" label="显示 Logo" valuePropName="checked">
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item name="showSlogan" label="显示副标题" valuePropName="checked">
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item name="showFooter" label="显示页脚" valuePropName="checked">
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item
                      name="showBackground"
                      label="启用背景"
                      valuePropName="checked"
                      tooltip="仅控制启用状态；背景类型与背景值在品牌配置中维护"
                    >
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item name="showLanguageSwitch" label="语言切换" valuePropName="checked">
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item
                      name="showThemeSwitch"
                      label="明暗切换"
                      valuePropName="checked"
                      tooltip="仅在品牌配置选择「简约黑白」时出现。其余预设自带亮色或暗色算法，明暗由租户品牌配置锁定；提供无效果的开关比不提供更差"
                    >
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item name="mobileOptimized" label="移动端优化" valuePropName="checked">
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                </Row>
              </SectionPanel>
            )}

            <SectionPanel
              id="lp-copy"
              title="页面文案"
              description={
                isStepPage
                  ? '留空时门户使用内置默认文案；这三项是本页面类型在门户上唯一可修改的内容'
                  : '留空时门户使用内置默认文案'
              }
            >
              <Row gutter={16}>
                <Col span={12}>
                  <Form.Item name="titleText" label="主标题" rules={[{ max: 128, message: '不超过 128 个字符' }]}>
                    <Input placeholder={PAGE_TYPE_LABELS[pageType]} allowClear />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="subtitleText" label="副标题" tooltip="关闭「显示副标题」时门户回落到品牌标语" rules={[{ max: 255, message: '不超过 255 个字符' }]}>
                    <Input placeholder="欢迎回来" allowClear />
                  </Form.Item>
                </Col>
                <Col span={8}>
                  <Form.Item name="submitButtonText" label="提交按钮文案" rules={[{ max: 64, message: '不超过 64 个字符' }]}>
                    <Input placeholder={defaultSubmitText(pageType)} allowClear />
                  </Form.Item>
                </Col>
                {isStepPage ? null : (
                  <>
                    <Col span={8}>
                      <Form.Item name="forgotLinkText" label="忘记密码链接文案" rules={[{ max: 64, message: '不超过 64 个字符' }]}>
                        <Input placeholder="找回密码" allowClear />
                      </Form.Item>
                    </Col>
                    <Col span={8}>
                    {/*
                     * 同一列在两种页面类型下作用不同：LOGIN 页为「注册账号」入口的文案，
                     * REGISTER 页后端将其作为「返回登录」的文案（页面配置没有单独一列存储后者）。
                     * 两处均标为「注册链接文案」时，管理员在注册页修改会误认为在修改注册入口。
                     */}
                      <Form.Item
                        name="registerLinkText"
                        label={isRegister ? '返回登录链接文案' : '注册链接文案'}
                        tooltip={
                          isRegister
                            ? '注册页底部「返回登录」链接的文案；页面配置没有单独一列存储，复用该列'
                            : '登录页上注册入口的文案。入口是否出现由「注册页」的「允许自助注册」决定，全新安装默认开启'
                        }
                        rules={[{ max: 64, message: '不超过 64 个字符' }]}
                      >
                        <Input placeholder={isRegister ? '已有账号，返回登录' : '注册账号'} allowClear />
                      </Form.Item>
                    </Col>
                  </>
                )}
              </Row>
            </SectionPanel>

            {isLogin ? (
              <SectionPanel
                id="lp-methods"
                title="登录方式"
                description="开关决定门户下发哪些方式，排序决定 Tab 顺序；未列在排序里的启用方式按默认顺序补在后面"
              >
                <Row gutter={16}>
                  <Col span={6}>
                    <Form.Item name="enablePassword" label="账号密码" valuePropName="checked">
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item name="enablePasskey" label="Passkey" valuePropName="checked">
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item name="enableMagicLink" label="邮箱链接" valuePropName="checked">
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item name="enableEmailOtp" label="邮箱验证码" valuePropName="checked">
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item name="enableSmsOtp" label="短信验证码" valuePropName="checked">
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item name="enableSocial" label="社会化登录" valuePropName="checked">
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item name="enableEnterpriseSso" label="企业身份源" valuePropName="checked">
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item name="enableCaptcha" label="图形验证码" valuePropName="checked">
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={12}>
                    <Form.Item
                      name="defaultMethod"
                      label="默认方式"
                      tooltip="门户打开时选中的页签。留空即跟随 Tab 顺序中的第一个可用方式，与门户的回落规则一致"
                      extra="仅列已启用的方式：停用的方式门户不渲染页签，配置在此处也不生效"
                    >
                      <Select options={defaultMethodChoices} />
                    </Form.Item>
                  </Col>
                  <Col span={12}>
                    <Form.Item name="methodOrder" label="Tab 顺序" tooltip="按点选先后排列，可反复调整；未列出的启用方式按默认顺序补在后面">
                      <Select mode="multiple" options={methodOrderChoices} placeholder={methodOrderPlaceholder} />
                    </Form.Item>
                  </Col>
                </Row>
              </SectionPanel>
            ) : null}

            {isLogin ? (
              <SectionPanel
                id="lp-social"
                title="第三方登录按钮"
                description="可选项来自本租户已配置的上游身份源，顺序即门户上的按钮顺序"
              >
                {idpsError ? (
                  <Alert
                    type="error"
                    showIcon
                    style={{ marginBottom: 12 }}
                    title="身份源列表读取失败"
                    description="没有拿到 /available-idps 的结果，可能是权限不足或服务端异常。"
                    action={<Button size="small" onClick={() => void loadIdps()}>重试</Button>}
                  />
                ) : null}
                {!idpsError && idps.length === 0 ? (
                  <Alert
                    type="info"
                    showIcon
                    style={{ marginBottom: 12 }}
                    title="当前租户还没有上游身份源"
                    description="需先在「平台设置 → 租户联邦」配置并启用 IdP，此处才有可添加的按钮；已配置的按钮仍可继续编辑。"
                  />
                ) : null}
                <Form.Item name="socialProviders" style={{ marginBottom: 0 }}>
                  <SocialButtonsField idps={idps} />
                </Form.Item>
              </SectionPanel>
            ) : null}

            {isRegister ? (
              <SectionPanel
                id="lp-fields"
                title="注册字段与自助注册"
                description="字段顺序即表单顺序；关闭自助注册后门户不提供注册入口"
                extra={
                  <>
                    <Button size="small" onClick={() => setReferenceOpen(true)}>字段参考</Button>
                    <Button size="small" onClick={() => void fillDefaultFields()}>填入默认字段配置</Button>
                  </>
                }
              >
                {verifyWarning ? (
                  <Alert type="warning" showIcon title={verifyWarning} style={{ marginBottom: 12 }} />
                ) : null}
                {attrError ? (
                  <Alert
                    type="info"
                    showIcon
                    style={{ marginBottom: 12 }}
                    title="无法读取本租户的自定义属性，预览可能比门户少渲染输入框"
                    description={
                      <>
                        {attrError}。后端会把「必填」或勾选「注册页展示」的自定义属性直接并入注册表单，
                        该列属于 attr 模块，当前账号无权限时无法读取。
                        {hasPermission('attr:read') ? '请重试' : '需要 attr:read 权限'}。
                      </>
                    }
                  />
                ) : null}
                <Row gutter={16}>
                  <Col span={6}>
                    <Form.Item
                      name="allowSelfRegister"
                      label="允许自助注册"
                      valuePropName="checked"
                      tooltip="登录页上的「注册账号」入口由该项决定，出厂默认开启。保存仅写入草稿，必须点击「发布」门户才生效"
                    >
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item
                      name="registerNeedVerify"
                      label="注册后需验证"
                      valuePropName="checked"
                      tooltip={
                        '出厂默认开启。通道由字段推出：字段名或类型为邮箱时使用邮件，为手机号时使用短信，两者都有时用户可在页面上切换。'
                        + '该项即「邮箱验证码注册」的开关，同时决定账号创建后的状态：开启 = 验证码仅证明联系方式归属，'
                        + '账号停在「待激活」并需管理员放行（除非下面的「核验通过即激活」开启）；关闭 = 创建后即为活跃态，可直接登录'
                      }
                    >
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item
                      name="registerAutoActivate"
                      label="核验通过即激活"
                      valuePropName="checked"
                      tooltip={
                        '出厂默认关闭，即历史行为。开启后验证码通过即把账号置为活跃，注册后可立即登录，无需管理员放行；'
                        + '仅在「注册后需验证」开启时有意义：不核验时账号创建后即为活跃态。'
                        + '关闭时账号停在「待激活」，需管理员在「身份管理 → 用户目录」中点击「激活」'
                      }
                    >
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={6}>
                    <Form.Item
                      name="registerCaptcha"
                      label="注册需验证码"
                      valuePropName="checked"
                      tooltip="图形验证码，用于拦截自动化批量注册。与「注册后需验证」作用不同：前者防机器人，后者证明该联系方式属于本人"
                    >
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                </Row>
                <Form.List name="registerFields">
                  {(fields, { add, remove, move }) => (
                    <div>
                      {fields.length > 0 ? (
                        <Row gutter={8} style={{ marginBottom: 4 }}>
                          <Col span={6}>
                            <span style={{ fontSize: 12, color: 'var(--nx-muted)' }}>
                              <span style={{ color: 'var(--nx-danger, #cf1322)', marginRight: 4 }}>*</span>
                              字段名
                            </span>
                          </Col>
                          <Col span={5}>
                            <span style={{ fontSize: 12, color: 'var(--nx-muted)' }}>显示名</span>
                          </Col>
                          <Col span={4}>
                            <span style={{ fontSize: 12, color: 'var(--nx-muted)' }}>类型</span>
                          </Col>
                          <Col span={4}>
                            <span style={{ fontSize: 12, color: 'var(--nx-muted)' }}>占位提示</span>
                          </Col>
                          <Col span={2}>
                            <span style={{ fontSize: 12, color: 'var(--nx-muted)' }}>必填</span>
                          </Col>
                          <Col span={3}>
                            <span style={{ fontSize: 12, color: 'var(--nx-muted)' }}>顺序</span>
                          </Col>
                        </Row>
                      ) : null}
                      {fields.map((field) => {
                        /*
                         * 类型取自 values 镜像而不是再次读取表单：onValuesChange 每次改动都会同步该镜像，
                         * 而「候选项」行仅在类型为下拉选择时出现，使用 Form.useWatch 会为每一行各挂一个订阅。
                         */
                        const rowType = normalizeType(values.registerFields?.[field.name]?.type);
                        return (
                          <div key={field.key} style={{ marginBottom: 12 }}>
                            <Row gutter={8}>
                              <Col span={6}>
                                <Form.Item
                                  name={[field.name, 'name']}
                                  style={{ marginBottom: 0 }}
                                  rules={[
                                    { required: true, message: '字段名不能为空' },
                                    {
                                      // extras 的键即字段名，后端与门户均按其取值；
                                      // 含空格或中文的键在 JSON 中合法，但无法被识别，配置后不生效
                                      pattern: /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/,
                                      message: '字母开头，只能含字母、数字与 . _ -，最长 64 位',
                                    },
                                    {
                                      validator: (_rule, value: unknown) => {
                                        const reason = REJECTED_FIELD_NAMES[String(value ?? '').trim().toLowerCase()];
                                        return reason ? Promise.reject(new Error(reason)) : Promise.resolve();
                                      },
                                    },
                                    {
                                      /*
                                       * 只警告、不拦截：后端保存注册页配置时不校验字段名词表，
                                       * 在此拦截会使仅修改页面标题的操作也被已存储的历史字段名阻止。
                                       * 但必须给出提示：清单外的名字其值仅写入 extra.registration.fields 快照，
                                       * 用户列表、用户详情、令牌声明中均不存在，保存与发布全程无错误，
                                       * 属于最难定位的一类静默失效。
                                       *
                                       * 清单加载中或未取到时一律不提示：此时 options 必然为空，
                                       * 提示会把每一行都误报为过期配置。
                                       */
                                      warningOnly: true,
                                      validator: (_rule, value: unknown) => {
                                        const name = String(value ?? '').trim();
                                        if (
                                          !name ||
                                          registerFieldsLoading ||
                                          registerFieldError ||
                                          REGISTER_FIRST_CLASS_FIELDS.has(name)
                                        ) {
                                          return Promise.resolve();
                                        }
                                        return findIamField(registerFieldOptions, name)
                                          ? Promise.resolve()
                                          : Promise.reject(
                                              new Error(
                                                '不在本租户的字段候选清单里：值仅保留在注册快照 extra.registration.fields，'
                                                  + '不会写入任何用户列，用户列表、详情与令牌声明中均不可见。'
                                                  + '如需采集该信息，请先到「身份管理 → 扩展属性」将其定义为扩展属性',
                                              ),
                                            );
                                      },
                                    },
                                  ]}
                                >
                                  <IamFieldSelect size="small" usage={IamFieldUsage.register} placeholder="选择字段" />
                                </Form.Item>
                              </Col>
                              <Col span={5}>
                                <Form.Item name={[field.name, 'label']} style={{ marginBottom: 0 }}>
                                  <Input size="small" placeholder="邮箱" />
                                </Form.Item>
                              </Col>
                              <Col span={4}>
                                <Form.Item name={[field.name, 'type']} style={{ marginBottom: 0 }}>
                                  <Select size="small" options={FIELD_TYPE_OPTIONS} placeholder="单行文本" />
                                </Form.Item>
                              </Col>
                              <Col span={4}>
                                <Form.Item name={[field.name, 'placeholder']} style={{ marginBottom: 0 }}>
                                  <Input size="small" placeholder="留空则用显示名" />
                                </Form.Item>
                              </Col>
                              <Col span={2}>
                                <Form.Item
                                  name={[field.name, 'required']}
                                  valuePropName="checked"
                                  style={{ marginBottom: 0 }}
                                >
                                  <Checkbox />
                                </Form.Item>
                              </Col>
                              <Col span={3} style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                                <Button
                                  type="link"
                                  size="small"
                                  aria-label="上移字段"
                                  title="上移字段"
                                  icon={<ArrowUpOutlined />}
                                  disabled={field.name === 0}
                                  onClick={() => move(field.name, field.name - 1)}
                                />
                                <Button
                                  type="link"
                                  size="small"
                                  aria-label="下移字段"
                                  title="下移字段"
                                  icon={<ArrowDownOutlined />}
                                  disabled={field.name === fields.length - 1}
                                  onClick={() => move(field.name, field.name + 1)}
                                />
                                <Button
                                  type="link"
                                  size="small"
                                  danger
                                  aria-label="删除字段"
                                  title="删除字段"
                                  icon={<DeleteOutlined />}
                                  onClick={() => remove(field.name)}
                                />
                              </Col>
                            </Row>
                            {rowType === 'select' ? (
                              <Row gutter={8} style={{ marginTop: 6 }}>
                                <Col span={24}>
                                  <Form.Item
                                    name={[field.name, 'options']}
                                    style={{ marginBottom: 0 }}
                                    // 无候选项的下拉在门户上会退化成单行输入框，配置为下拉而实际得到文本框，
                                    // 且全程无错误提示，因此必须在录入时拦截
                                    rules={[
                                      {
                                        validator: (_rule, value: unknown) =>
                                          Array.isArray(value) && value.length > 0
                                            ? Promise.resolve()
                                            : Promise.reject(new Error('下拉选择至少要有一个候选项')),
                                      },
                                    ]}
                                  >
                                    <RegisterOptionsField />
                                  </Form.Item>
                                </Col>
                              </Row>
                            ) : null}
                            {rowType === 'select' || rowType === 'email' || rowType === 'mobile' ? (
                              <div style={{ marginTop: 4, fontSize: 12, color: 'var(--nx-muted)' }}>
                                {FIELD_TYPE_HINTS[rowType]}
                              </div>
                            ) : null}
                          </div>
                        );
                      })}
                      <Space>
                        <Button size="small" icon={<PlusOutlined />} onClick={() => add({ type: 'text', required: false })}>
                          添加字段
                        </Button>
                        <Hint>字段名下拉仅列「值可写入用户资料列或本租户扩展属性」的字段</Hint>
                      </Space>
                      <div style={{ marginTop: 6 }}>
                        <Hint>
                          username / password 由门户恒定渲染，confirmPassword / verificationCode 由门户追加，
                          这四个配置后仅可修改显示名与占位提示；email / mobile / mobileCountryCode / displayName
                          是注册请求的一级字段，各自还需通过唯一性、口令策略、验证码归属核验与查重，因此也不在下拉中。
                          已配置的行照常生效，并显示在下拉框的「历史值」分组下，不属于过期配置，
                          出厂默认的 email 行即属于此类。各字段值的最终写入位置见「字段参考」。
                        </Hint>
                      </div>
                    </div>
                  )}
                </Form.List>
              </SectionPanel>
            ) : null}

            {isLogin || isRegister ? (
              <SectionPanel id="lp-agreement" title="协议确认" description="开启后必须勾选协议才能提交，链接列表是 JSON 数组">
                <Row gutter={16}>
                  <Col span={6}>
                    <Form.Item name="agreementRequired" label="必须同意协议" valuePropName="checked">
                      <Switch size="small" />
                    </Form.Item>
                  </Col>
                  <Col span={18}>
                    <Form.Item name="agreementText" label="协议提示文案" rules={[{ max: 1024, message: '不超过 1024 个字符' }]}>
                      <Input placeholder="我已阅读并同意相关协议" allowClear />
                    </Form.Item>
                  </Col>
                  <Col span={24}>
                    <Alert
                      type="info"
                      showIcon
                      style={{ marginBottom: 12 }}
                      title="协议地址会弹窗内嵌渲染，必须填公网可直接访问的 HTML 文件"
                      description={`点击链接在登录页/注册页的弹窗内渲染，不跳转页面。地址必须为可匿名访问的 HTML 文档，弹窗使用禁脚本的沙箱 iframe 承载，因此不会执行对方页面中的任何脚本。若对方站点禁止内嵌（X-Frame-Options / frame-ancestors），弹窗显示空白；该情况不属于配置错误，浏览器无法区分「渲染成功」与「被拦截的空白」，因此弹窗底部常驻「在新标签页打开」入口。PDF、Word 等文档同样可能显示空白，需要直接在新标签页打开时，为该条链接添加 "target":"_blank"；仅 _blank 取值特殊处理，其它取值一律使用弹窗。`}
                    />
                    <Form.Item
                      name="agreementLinks"
                      label="协议链接（JSON）"
                      rules={[jsonRule('协议链接', 'array')]}
                      style={{ marginBottom: 0 }}
                    >
                      <Input.TextArea
                        rows={4}
                        className="nx-mono"
                        placeholder={'[{"text":"服务协议","url":"https://example.com/terms.html"},{"text":"隐私政策","url":"https://example.com/privacy.pdf","target":"_blank"}]'}
                      />
                    </Form.Item>
                  </Col>
                </Row>
              </SectionPanel>
            ) : null}

            <SectionPanel
              id="lp-advanced"
              title="高级自定义"
              description={
                isStepPage
                  ? '本页没有独立外壳，customCss / customJs / 上下 HTML 均不会被注入，因此已隐藏；多语言覆盖对本页有效'
                  : '随渲染契约下发给门户；customCss 会被注入，脚本类字段不会'
              }
            >
              <Alert
                type="warning"
                showIcon
                style={{ marginBottom: 14 }}
                title="自定义脚本不会在预览中执行，登录门户也不会自动执行"
                description="customJs / customHtmlTop / customHtmlBottom 仅被保存并随配置下发。在输入口令的页面上执行来自数据库的脚本，等同于向任何持有 login-page:write 权限者开放凭据钓鱼能力，因此前端刻意不注入、不执行；customCss 仅影响样式，会被门户注入。"
              />
              <Row gutter={16}>
                {isStepPage ? null : (
                  <>
                    <Col span={24}>
                      <Form.Item name="customCss" label="自定义 CSS">
                        <Input.TextArea rows={3} className="nx-mono" />
                      </Form.Item>
                    </Col>
                    <Col span={24}>
                      <Form.Item name="customHtmlTop" label="表单上方 HTML（不执行）">
                        <Input.TextArea rows={2} className="nx-mono" />
                      </Form.Item>
                    </Col>
                    <Col span={24}>
                      <Form.Item name="customHtmlBottom" label="表单下方 HTML（不执行）">
                        <Input.TextArea rows={2} className="nx-mono" />
                      </Form.Item>
                    </Col>
                    <Col span={24}>
                      <Form.Item name="customJs" label="自定义 JS（不执行）">
                        <Input.TextArea rows={2} className="nx-mono" />
                      </Form.Item>
                    </Col>
                  </>
                )}
                <Col span={24}>
                  <Form.Item
                    name="i18nOverrides"
                    label="多语言文案覆盖（JSON）"
                    tooltip='形如 {"en-US":{"login.title":"Sign in"}}，门户按 locale.key 取值'
                    rules={[jsonRule('多语言覆盖', 'object')]}
                  >
                    <Input.TextArea rows={3} className="nx-mono" placeholder='{"en-US":{"login.title":"Sign in"}}' />
                  </Form.Item>
                </Col>
                <Col span={24}>
                  <Form.Item
                    name="changeNote"
                    label="本次修改说明"
                    style={{ marginBottom: 0 }}
                    rules={[{ max: 512, message: '不超过 512 个字符' }]}
                  >
                    <Input placeholder="记录在版本历史中，便于回滚时辨认" allowClear />
                  </Form.Item>
                </Col>
              </Row>
            </SectionPanel>
          </Form>
        </Col>

        {/*
          预览吸顶。top 必须避开顶栏与分节导航：顶栏为 sticky 且 z-index 更高，
          固定值 16 会使滚动时预览标题行被顶栏遮挡，继续滚动还会被导航条遮挡。
        */}
        <Col
          xs={24}
          xl={10}
          style={{
            position: 'sticky',
            top: (prefs.fixedHeader ? headerTotalHeight(prefs, narrowHeader) : 0) + SECTION_NAV_OFFSET,
            alignSelf: 'flex-start',
          }}
        >
          <SectionPanel
            id="lp-preview"
            title="实时预览"
            description={
              isStepPage
                ? `${PAGE_TYPE_LABELS[pageType]}：外壳（版式、Logo、背景、页脚）取自已发布的登录页配置，只有主标题、副标题与提交按钮由左侧表单驱动`
                : `${PAGE_TYPE_LABELS[pageType]}，由左侧表单值实时驱动，复用登录门户的 LoginShell 渲染；不是截图`
            }
            extra={<Hint>缩放 60% · 外观与明暗基调取自当前已发布品牌，不跟随控制台</Hint>}
          >
            <PortalPreview
              brand={brand}
              page={previewPage}
              social={activeSocial}
              mode={previewMode}
              attrSchemas={attrSchemas}
              stepText={
                isStepPage
                  ? { titleText: values.titleText, subtitleText: values.subtitleText, submitButtonText: values.submitButtonText }
                  : undefined
              }
            />
            <div style={{ marginTop: 10 }}>
              <KeyValue
                columns={2}
                items={[
                  {
                    label: '版式',
                    value: stepShell
                      ? `${stepShell.layout || 'CENTER_CARD'}（来自登录页配置）`
                      : values.layout || 'CENTER_CARD',
                  },
                  {
                    label: '下发给门户的登录方式',
                    value: enabledMethods.map((method) => METHOD_LABELS[method] ?? method).join('、') || '无',
                  },
                  { label: '第三方按钮', value: `${activeSocial.length} 个` },
                  {
                    label: '注册字段',
                    // 仅显示配置字段数会使管理员误认为门户渲染数量相同：恒定字段与自动并入的自定义属性不在该列中
                    value: isRegister
                      ? `配置 ${(values.registerFields ?? []).length} 个 · 门户渲染 ${previewFields.length} 个`
                      : `${(values.registerFields ?? []).length} 个`,
                  },
                ]}
              />
            </div>
            <div style={{ marginTop: 8 }}>
              <Hint>预览里的输入框与按钮是渲染示意，不可交互；只有登录方式切换可以点击。</Hint>
            </div>
          </SectionPanel>
        </Col>
      </Row>

      <Drawer
        title="注册页字段参考"
        size={880}
        open={referenceOpen}
        onClose={() => setReferenceOpen(false)}
        destroyOnHidden
      >
        <Toolbar>
          <Hint>
            当前配置 {(values.registerFields ?? []).length} 个字段 · 门户实际渲染 {previewFields.length} 个
          </Hint>
          <div style={{ flex: 1 }} />
          {canWrite ? null : <Hint>只读：没有 login-page:write 权限，下面的「追加」按钮不可用</Hint>}
        </Toolbar>

        <SectionPanel
          title="恒定字段"
          description="这四个字段不由「注册字段」控制，配置后也不会增加输入项；列在此处用于说明其在门户上的来源"
        >
          <DataTable
            size="small"
            rowKey="name"
            source={{ records: PINNED_FIELD_ROWS, loading: false, pagination: false }}
            columns={[
              { title: '字段名', dataIndex: 'name', width: 160, render: (value: string) => <span className="nx-mono">{value}</span> },
              { title: '显示名', dataIndex: 'label', width: 110 },
              { title: '说明', dataIndex: 'note' },
            ]}
          />
        </SectionPanel>

        <SectionPanel title="字段类型" description="「类型」下拉的七个取值，以及门户各自渲染的控件">
          <DataTable
            size="small"
            rowKey="value"
            source={{
              records: (Object.keys(FIELD_TYPE_LABELS) as FieldType[]).map((value) => ({
                value,
                label: FIELD_TYPE_LABELS[value],
                hint: FIELD_TYPE_HINTS[value],
              })),
              loading: false,
              pagination: false,
            }}
            columns={[
              { title: '类型值', dataIndex: 'value', width: 110, render: (value: string) => <span className="nx-mono">{value}</span> },
              { title: '名称', dataIndex: 'label', width: 110 },
              { title: '门户渲染结果', dataIndex: 'hint' },
            ]}
          />
          <div style={{ marginTop: 8 }}>
            <Hint>
              无法识别的类型串一律按 text 渲染，不报错也不丢弃字段；历史配置中的 TEXT / TEL / TEXTAREA
              等大写写法在载入时已归一化，与后端 RegisterService.normalizeType 使用同一张对照表。
            </Hint>
          </div>
        </SectionPanel>

        <SectionPanel
          title="字段名候选与落点"
          description="与「注册字段」的字段名下拉框为同一份清单，来自后端 RegisterFieldProvider；点击「追加」加入注册字段列表，仍可修改显示名、类型与占位提示"
        >
          {registerFieldError ? (
            <Alert
              type="error"
              showIcon
              style={{ marginBottom: 12 }}
              title="候选字段读取失败"
              description={`${registerFieldError}。字段名下拉框读取同一份清单，此时仅显示已保存的值，无法选择新字段。`}
              action={<Button size="small" onClick={reloadRegisterFields}>重试</Button>}
            />
          ) : null}
          <ul className="nx-muted" style={{ margin: '0 0 10px', paddingLeft: 18, fontSize: 12, lineHeight: 1.9 }}>
            <li>
              <strong>用户资料列</strong>
              {countOf(registerFieldLanding.columns)}：值由后端注册流程分流后写入 nxi_user 的对应列，
              用户列表、用户详情与令牌声明中均可见。具体列名见下表各行说明。
            </li>
            <li>
              <strong>扩展属性 nxi_user.attributes.&lt;键&gt;</strong>
              {countOf(registerFieldLanding.attributes)}：仅列本租户已定义的扩展属性，
              需先在「身份管理 → 扩展属性」中添加，此处才会增加一行。
            </li>
            <li>
              <strong>仅注册快照 extra.registration.fields</strong>：名字不在上述清单内时的第三种写入位置。
              值可采集并存储，但用户列表、用户详情与令牌声明中均不存在，只能查阅 JSON。
              下拉框刻意不提供这一类：提供无法写入任何列的名字比不提供下拉框更差。
              历史配置中已存储的名字仍照常渲染，并在字段名下方给出黄色告警。
            </li>
          </ul>
          <DataTable<IamFieldOption>
            size="small"
            rowKey={(row) => row.name}
            source={{ records: registerFieldOptions, loading: registerFieldsLoading, pagination: false }}
            locale={{
              emptyText: (
                <div className="nx-empty">
                  {registerFieldsLoading ? '正在加载候选字段…' : '后端没有返回任何候选字段'}
                </div>
              ),
            }}
            columns={[
              {
                title: '字段名',
                dataIndex: 'name',
                width: 150,
                render: (value: string) => <span className="nx-mono">{value}</span>,
              },
              { title: '中文名', dataIndex: 'label', width: 110 },
              {
                title: '门户控件',
                key: 'control',
                width: 100,
                render: (_: unknown, row: IamFieldOption) => FIELD_TYPE_LABELS[registerControlOf(row.type)],
              },
              {
                title: '值写入位置',
                key: 'landing',
                render: (_: unknown, row: IamFieldOption) => describeIamField(row),
              },
              {
                title: '',
                key: 'action',
                width: 100,
                render: (_: unknown, row: IamFieldOption) => {
                  const taken = takenFieldNames.has(row.name.trim().toLowerCase());
                  return taken ? (
                    <Tag>已存在</Tag>
                  ) : (
                    /*
                     * 该抽屉渲染在 Form 外部，继承不到 Form 的 disabled 上下文（「填入默认字段配置」按钮可继承），
                     * 因此必须自行判断权限：只读账号点击后仍会修改表单存储，而输入框为禁用状态，修改不可见。
                     */
                    <Button
                      size="small"
                      icon={<PlusOutlined />}
                      disabled={!canWrite}
                      onClick={() => appendPreset(presetOf(row))}
                    >
                      追加
                    </Button>
                  );
                },
              },
            ]}
          />
          <div style={{ marginTop: 8 }}>
            <Hint>
              「已存在」包含两种情况：已在下方的注册字段列表中，或属于本租户的扩展属性。
              后者由后端自动并入表单，重复配置会造成同名冲突，此时类型与候选项以 Schema 为准、必填取两者的「或」，
              该行不等于门户渲染的输入项。类型标为「下拉选择」的字段，目录不附带候选项，
              追加后需在该行补充，否则保存时被拦截：门户上无候选项的下拉会退化成单行输入框。
            </Hint>
          </div>
        </SectionPanel>

        <SectionPanel
          title="本租户的自定义属性"
          description="必填或勾选「注册页展示」的属性会被后端自动并入注册表单，无需也不应在「注册字段」中重复配置"
          extra={
            hasPermission('attr:read') ? (
              <Typography.Link style={{ fontSize: 12 }} onClick={() => navigate('/identity/attr-schemas')}>
                前往「身份管理 → 自定义属性」
              </Typography.Link>
            ) : (
              <Hint>需要 attr:read 权限</Hint>
            )
          }
        >
          {attrError ? (
            <Alert type="info" showIcon title="无法读取自定义属性" description={attrError} />
          ) : attrSchemas.length === 0 ? (
            <Hint>本租户尚无自定义属性。该栏为空属于正常状态，不是读取失败。</Hint>
          ) : (
            <DataTable<RegisterAttrSchema>
              size="small"
              rowKey={(row) => row.fieldKey ?? ''}
              source={{ records: attrSchemas, loading: false, pagination: false }}
              columns={[
                {
                  title: '属性键',
                  dataIndex: 'fieldKey',
                  width: 150,
                  render: (value: string) => <span className="nx-mono">{value}</span>,
                },
                { title: '显示名', dataIndex: 'fieldLabel', width: 120, render: (value: string) => value || '-' },
                {
                  title: '属性类型',
                  dataIndex: 'fieldType',
                  width: 100,
                  render: (value: string) => <span className="nx-mono">{value || 'STRING'}</span>,
                },
                {
                  title: '注册页控件',
                  key: 'control',
                  width: 110,
                  render: (_: unknown, row: RegisterAttrSchema) => {
                    const merged = attrOnForm.find((field) => field.name === row.fieldKey);
                    return merged ? FIELD_TYPE_LABELS[normalizeType(merged.type)] : '-';
                  },
                },
                { title: '必填', dataIndex: 'required', width: 70, render: (value: boolean | null) => (value ? '是' : '否') },
                {
                  title: '注册页展示',
                  dataIndex: 'showOnRegister',
                  width: 90,
                  render: (value: boolean | null) => (value ? '是' : '否'),
                },
                {
                  title: '是否并入表单',
                  key: 'onForm',
                  width: 100,
                  render: (_: unknown, row: RegisterAttrSchema) =>
                    attrOnForm.some((field) => field.name === row.fieldKey) ? <ToneTag tone="success">会</ToneTag> : <Tag>不会</Tag>,
                },
              ]}
            />
          )}
          {forcedAttrs.length > 0 ? (
            <Alert
              type="warning"
              showIcon
              style={{ marginTop: 12 }}
              title={`必填但未勾选「注册页展示」：${forcedAttrs.join('、')}`}
              description="门户会将这些字段渲染进表单。未勾选「注册页展示」的必填字段不会出现在表单中，建号将以 ATTR_SCHEMA_INVALID 失败，错误直接返回终端用户，后端仅记录 warn 日志。请补勾「注册页展示」或取消必填。"
            />
          ) : null}
        </SectionPanel>

        <SectionPanel title="邮箱 / 短信验证码注册" description="「注册后需验证」开启后，通道完全由字段推出，没有单独一列可选">
          <KeyValue
            columns={2}
            items={[
              {
                label: '推出的通道',
                value: registerChannels.length === 0
                  ? '无（字段里没有邮箱也没有手机号）'
                  : registerChannels.map((item) => (item === 'MOBILE' ? '短信' : '邮箱')).join('、'),
              },
              {
                label: '邮件通道',
                value: channelReady.mail === true ? '已配置默认通道' : channelReady.mail === false ? '未配置' : '未能探测（无权限或请求失败）',
              },
              {
                label: '短信通道',
                value: channelReady.sms === true ? '已配置默认通道' : channelReady.sms === false ? '未配置' : '未能探测（无权限或请求失败）',
              },
              {
                label: '多通道时',
                value: registerChannels.length > 1 ? '用户在注册页顶部自行切换' : '仅显示一个通道，不提供切换',
              },
            ]}
          />
          <div style={{ marginTop: 10 }}>
            <Hint>
              判定规则：字段名为 email 或类型为 email → 邮箱；字段名为 mobile / phone 或类型为 mobile → 短信。
              无法推出通道时「注册后需验证」不生效：界面显示为开启，实际既不发送验证码也不校验。
              验证码发送失败只记录一条 warn 日志，门户仍提示「已发送」，因此通道未配置时注册会静默停滞。
              {hasPermission('mail:read') || hasPermission('sms:read')
                ? '请在「通知与集成」下的邮件 / 短信通道确认已配置并启用。'
                : '需要 mail:read / sms:read 权限才能在「通知与集成」下查看通道配置。'}
            </Hint>
          </div>
        </SectionPanel>
      </Drawer>

      <Drawer
        title={`服务端解析结果（${PAGE_TYPE_LABELS[pageType]}）`}
        size={920}
        open={serverOpen}
        onClose={() => setServerOpen(false)}
        destroyOnHidden
      >
        <Toolbar>
          <Segmented
            value={serverDraft ? 'draft' : 'published'}
            onChange={(mode) => setServerDraft(mode === 'draft')}
            options={[
              { label: '草稿态', value: 'draft' },
              { label: '已发布', value: 'published' },
            ]}
          />
          <div style={{ flex: 1 }} />
          <Hint>资源 URL、品牌上下文、社交按钮回落与登录方式排序均由后端计算</Hint>
        </Toolbar>
        {serverView ? (
          <>
            <PortalPreview
              brand={brandFromView(serverView.config, brand)}
              page={stepShell ? { ...stepShell, pageType: serverView.pageType ?? pageType } : viewToLoginPage(serverView)}
              social={serverView.socialProviders ?? []}
              mode={previewMode}
              attrSchemas={attrSchemas}
              stepText={
                isStepPage
                  ? {
                    titleText: serverView.config?.titleText,
                    subtitleText: serverView.config?.subtitleText,
                    submitButtonText: serverView.config?.submitButtonText,
                  }
                  : undefined
              }
            />
            <div style={{ marginTop: 14 }}>
              <KeyValue
                columns={2}
                items={[
                  { label: '生效版本号', value: `v${serverView.configVersion ?? 0}` },
                  {
                    label: '版式',
                    value: stepShell
                      ? `${stepShell.layout || 'CENTER_CARD'}（来自登录页配置）`
                      : serverView.layout || 'CENTER_CARD',
                  },
                  { label: '默认登录方式', value: METHOD_LABELS[serverView.defaultMethod ?? ''] ?? serverView.defaultMethod ?? 'PASSWORD' },
                  { label: '允许自助注册', value: serverView.allowSelfRegister ? '是' : '否' },
                  {
                    label: '登录方式（已排序）',
                    value: (serverView.enabledMethods ?? []).map((method) => METHOD_LABELS[method] ?? method).join('、') || '无',
                  },
                  {
                    label: '社交按钮',
                    value: (serverView.socialProviders ?? [])
                      .map((button) => button.label || button.idpCode || '-')
                      .join('、') || '无',
                  },
                  { label: '注册字段', value: `${(serverView.registerFields ?? []).length} 个` },
                  { label: '多语言覆盖', value: `${Object.keys(serverView.i18n ?? {}).length} 条` },
                ]}
              />
            </div>
            <div style={{ marginTop: 14 }}>
              <Hint>下发给门户的 config 快照</Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={serverView.config ?? {}} maxHeight={320} />
              </div>
            </div>
          </>
        ) : (
          <Hint>{serverLoading ? '加载中…' : '解析结果获取失败'}</Hint>
        )}
      </Drawer>

      <Drawer
        title={`版本历史（${PAGE_TYPE_LABELS[pageType]}）`}
        size={960}
        open={versionsOpen}
        onClose={() => setVersionsOpen(false)}
        destroyOnHidden
      >
        <Toolbar>
          <Select
            allowClear
            placeholder="左侧版本"
            style={{ width: 190 }}
            options={versionOptions}
            value={leftId}
            onChange={setLeftId}
          />
          <Select
            allowClear
            placeholder="右侧版本"
            style={{ width: 190 }}
            options={versionOptions}
            value={rightId}
            onChange={setRightId}
          />
          <Button loading={diffLoading} disabled={leftId == null || rightId == null} onClick={() => void loadDiff()}>
            对比
          </Button>
          <Button onClick={() => void reloadVersions()}>刷新</Button>
        </Toolbar>
        {diff ? (
          <div style={{ marginBottom: 16 }}>
            <Hint>{diff.length === 0 ? '两个版本的内容完全一致' : `共 ${diff.length} 处差异（左 → 右）`}</Hint>
            <div style={{ marginTop: 6 }}>
              <DataTable<DiffRow>
                source={{ records: diff, loading: diffLoading, pagination: false }}
                rowKey="field"
                size="small"
                columns={diffColumns}
              />
            </div>
          </div>
        ) : null}
        <DataTable<ConfigVersion> source={versions} columns={versionColumns} />
      </Drawer>

      <Modal
        title={snapshot ? `v${snapshot.version} 快照` : '快照'}
        width={760}
        open={snapshot !== null}
        onCancel={() => setSnapshot(null)}
        footer={<Button onClick={() => setSnapshot(null)}>关闭</Button>}
        destroyOnHidden
      >
        {snapshot ? <JsonBlock value={parseJson(snapshot.snapshot, {})} maxHeight={460} /> : null}
      </Modal>
    </PageContainer>
  );
}
