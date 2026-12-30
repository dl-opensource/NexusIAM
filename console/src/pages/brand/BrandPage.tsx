import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Col,
  ColorPicker,
  ConfigProvider,
  Drawer,
  Form,
  Input,
  InputNumber,
  Modal,
  Row,
  Segmented,
  Select,
  Space,
  Upload,
  type TableColumnsType,
} from 'antd';
import { UploadOutlined } from '@ant-design/icons';
import type { BrandConfig, FooterLink, LoginPageConfig } from '@/api/auth';
import { get, post, type PageResult } from '@/api/client';
import { AssetImageUpload, IMAGE_SPECS } from '@/components/AssetImageUpload';
import { DataTable } from '@/components/DataTable';
import { PageContainer } from '@/components/PageContainer';
import { PrimarySwatches, ThemePresetPicker, useThemeCatalog, type ThemePreset } from '@/components/ThemePresetPicker';
import { ThemeLibraryDrawer, type ThemeBody } from '@/components/ThemeLibrary';
import { ConfirmAction, Hint, JsonBlock, KeyValue, SectionPanel, StatusTag, Toolbar } from '@/components/ui';
import { useLoginPage } from '@/hooks/useLoginPage';
import { usePagedTable } from '@/hooks/usePagedTable';
import { LoginShell } from '@/pages/login/LoginShell';
import { useBrand } from '@/store/brand';
import { toastError, toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { presetOf } from '@/theme/presets';
import { MAX_BORDER_RADIUS, portalThemeScope, resolveConsoleTheme, themeModeOf } from '@/theme/tokens';
import { formatTime } from '@/utils/format';
import { jsonRule } from '@/utils/json';

/** GET /api/v1/brand：nxi_brand_config 主表实体，Logo 一律是资源 ID，themeTokens / footerLinks 是 JSON 字符串 */
interface BrandEntity {
  id?: number;
  tenantId?: number;
  platformName?: string;
  shortName?: string;
  slogan?: string;
  copyrightText?: string;
  logoLightAssetId?: number | null;
  logoDarkAssetId?: number | null;
  faviconAssetId?: number | null;
  emailLogoAssetId?: number | null;
  primaryColor?: string;
  secondaryColor?: string;
  successColor?: string;
  warningColor?: string;
  errorColor?: string;
  colorScheme?: string;
  borderRadius?: number | null;
  fontFamily?: string;
  themePreset?: string;
  themeTokens?: string | null;
  loginBackgroundType?: string;
  loginBackgroundValue?: string | null;
  loginBackgroundAssetId?: number | null;
  consoleLayout?: string;
  footerLinks?: string | null;
  customCss?: string | null;
  customJs?: string | null;
  customHeadHtml?: string | null;
  status?: string;
  updatedAt?: string;
  updatedBy?: string;
}

/** GET /api/v1/brand/preview：BrandService.previewContext 的输出 */
interface PreviewContext {
  mode?: string;
  fromDraft?: boolean;
  brand?: Record<string, unknown>;
  cssVariables?: Record<string, string>;
  logoUrls?: {
    light?: string;
    dark?: string;
    favicon?: string;
    emailLogo?: string;
    loginBackground?: string;
  };
}

/** GET /api/v1/brand/versions 的单行 */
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

/** GET /api/v1/brand/diff 的单行 */
interface DiffRow {
  field?: string;
  left?: unknown;
  right?: unknown;
  changeType?: string;
}

/** 表单里的 JSON 字段一律以文本编辑，提交前再解析 */
interface BrandFormValues {
  platformName?: string;
  shortName?: string;
  slogan?: string;
  copyrightText?: string;
  logoLightAssetId?: number | null;
  logoDarkAssetId?: number | null;
  faviconAssetId?: number | null;
  emailLogoAssetId?: number | null;
  loginBackgroundAssetId?: number | null;
  primaryColor?: string;
  secondaryColor?: string;
  successColor?: string;
  warningColor?: string;
  errorColor?: string;
  colorScheme?: string;
  borderRadius?: number | null;
  fontFamily?: string;
  themePreset?: string;
  themeTokens?: string;
  loginBackgroundType?: string;
  loginBackgroundValue?: string;
  footerLinks?: string;
  customCss?: string;
  customJs?: string;
  customHeadHtml?: string;
  changeNote?: string;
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

const COLOR_SCHEME_OPTIONS = [
  { label: '亮色', value: 'LIGHT' },
  { label: '暗色', value: 'DARK' },
  { label: '跟随系统', value: 'AUTO' },
];

// 与 BrandService.BACKGROUND_TYPES 一致，后端保存草稿时会拒绝这个名单之外的取值
const BACKGROUND_TYPE_OPTIONS = [
  { label: '纯色', value: 'COLOR' },
  { label: '渐变', value: 'GRADIENT' },
  { label: '图片', value: 'IMAGE' },
];

const HEX_RULE = { pattern: /^#[0-9a-fA-F]{3,8}$/, message: '颜色必须是 #RGB 或 #RRGGBB 形式' };

function textOf(value: unknown): string | undefined {
  return value == null ? undefined : String(value);
}

/** 空白串按「未配置」处理：清空输入框留下的是 ''，作为取值使用会渲染出空白背景 */
function blankToUndef(value?: string): string | undefined {
  return value && value.trim() !== '' ? value.trim() : undefined;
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

/** JSON 列在主表里是字符串、在版本快照里已是对象，两种形态都要能回填 */
function jsonTextOf(value: unknown): string | undefined {
  if (value == null) {
    return undefined;
  }
  return typeof value === 'string' ? value : JSON.stringify(value, null, 2);
}

/** 主表实体与草稿快照字段名一致；差别只在 themeTokens / footerLinks，快照里已是解析后的对象，由 jsonTextOf 兼容 */
function toFormValues(source: BrandEntity): BrandFormValues {
  return {
    platformName: textOf(source.platformName),
    shortName: textOf(source.shortName),
    slogan: textOf(source.slogan),
    copyrightText: textOf(source.copyrightText),
    logoLightAssetId: numberOf(source.logoLightAssetId) ?? null,
    logoDarkAssetId: numberOf(source.logoDarkAssetId) ?? null,
    faviconAssetId: numberOf(source.faviconAssetId) ?? null,
    emailLogoAssetId: numberOf(source.emailLogoAssetId) ?? null,
    loginBackgroundAssetId: numberOf(source.loginBackgroundAssetId) ?? null,
    primaryColor: textOf(source.primaryColor),
    secondaryColor: textOf(source.secondaryColor),
    successColor: textOf(source.successColor),
    warningColor: textOf(source.warningColor),
    errorColor: textOf(source.errorColor),
    colorScheme: textOf(source.colorScheme),
    borderRadius: numberOf(source.borderRadius),
    fontFamily: textOf(source.fontFamily),
    themePreset: textOf(source.themePreset),
    themeTokens: jsonTextOf(source.themeTokens),
    loginBackgroundType: textOf(source.loginBackgroundType),
    loginBackgroundValue: textOf(source.loginBackgroundValue),
    footerLinks: jsonTextOf(source.footerLinks),
    customCss: textOf(source.customCss),
    customJs: textOf(source.customJs),
    customHeadHtml: textOf(source.customHeadHtml),
    changeNote: undefined,
  };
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

/**
 * 表单值 → BrandSaveRequest。
 *
 * 后端 mergeRequest 把 null 读作「这次没带、保持原值」，所以要清空的文本一律提交空串而不是 null。
 * 资源 ID 是数值列，没有空串可提交，而界面上的「清除」只能把表单值置成 null —— 正好落进第一条，
 * 于是「点清除 logo 没有生效」。这里按 0 上报「解绑」：本仓一直用 0 表达「无」
 * （app_id=0 指平台自身、nxi_org.parent_id=0 指根组织），而资产主键自增从 1 起，0 不可能是真实资源。
 * 后端 SnapshotMerge 收到 0 就把该键从草稿里删掉，发布时再显式写 NULL 到主表。
 */
function toPayload(values: BrandFormValues): Record<string, unknown> {
  return {
    platformName: values.platformName?.trim() ?? '',
    shortName: values.shortName?.trim() ?? '',
    slogan: values.slogan?.trim() ?? '',
    copyrightText: values.copyrightText?.trim() ?? '',
    logoLightAssetId: values.logoLightAssetId ?? 0,
    logoDarkAssetId: values.logoDarkAssetId ?? 0,
    faviconAssetId: values.faviconAssetId ?? 0,
    emailLogoAssetId: values.emailLogoAssetId ?? 0,
    loginBackgroundAssetId: values.loginBackgroundAssetId ?? 0,
    primaryColor: values.primaryColor ?? undefined,
    secondaryColor: values.secondaryColor ?? undefined,
    successColor: values.successColor ?? undefined,
    warningColor: values.warningColor ?? undefined,
    errorColor: values.errorColor ?? undefined,
    colorScheme: values.colorScheme ?? undefined,
    borderRadius: values.borderRadius ?? 2,
    fontFamily: values.fontFamily?.trim() ?? '',
    themePreset: values.themePreset?.trim() ?? '',
    themeTokens: parseJson(values.themeTokens, {}),
    loginBackgroundType: values.loginBackgroundType ?? undefined,
    loginBackgroundValue: values.loginBackgroundValue?.trim() ?? '',
    footerLinks: parseJson(values.footerLinks, []),
    customCss: values.customCss ?? '',
    customJs: values.customJs ?? '',
    customHeadHtml: values.customHeadHtml ?? '',
    changeNote: values.changeNote?.trim() || undefined,
  };
}

/** 版本快照（服务端已解析资源 URL）→ 前端 BrandConfig，供 LoginShell 与 buildConsoleTheme 使用 */
function brandFromSnapshot(snapshot: Record<string, unknown>, logoUrls?: PreviewContext['logoUrls']): BrandConfig {
  return {
    platformName: textOf(snapshot.platformName),
    shortName: textOf(snapshot.shortName),
    slogan: textOf(snapshot.slogan),
    copyrightText: textOf(snapshot.copyrightText),
    logoLightUrl: logoUrls?.light || undefined,
    logoDarkUrl: logoUrls?.dark || undefined,
    faviconUrl: logoUrls?.favicon || undefined,
    primaryColor: textOf(snapshot.primaryColor),
    colorScheme: textOf(snapshot.colorScheme),
    loginBackgroundType: textOf(snapshot.loginBackgroundType),
    loginBackgroundValue: logoUrls?.loginBackground || textOf(snapshot.loginBackgroundValue) || undefined,
    borderRadius: numberOf(snapshot.borderRadius),
    fontFamily: textOf(snapshot.fontFamily),
    footerLinks: Array.isArray(snapshot.footerLinks) ? (snapshot.footerLinks as FooterLink[]) : [],
  };
}

const PREVIEW_SCALE = 0.6;

/**
 * 后端 LOGIN 配置尚未取得时的兜底，逐项对齐 nxi_login_page_config 的列默认值
 * （layout=CENTER_CARD、show_logo=1、show_slogan=0、show_background=1、show_footer=1）。
 *
 * 标题与按钮文案不在这里固定：LoginShell 会按页面类型取内置文案，租户配置了 titleText
 * 即使用租户的值，预览再硬编码一句「登录」等于替租户做出决定。
 */
const FALLBACK_LOGIN_PAGE: LoginPageConfig = {
  layout: 'CENTER_CARD',
  enabledMethods: ['PASSWORD'],
  config: { showLogo: 1, showSlogan: 0, showBackground: 1, showFooter: 1 },
};

interface LoginPreviewProps {
  brand: BrandConfig;
  /**
   * 登录页配置中的 LOGIN 配置：版式、元素开关、分栏比例、分栏图均由其决定。
   * 预览不得把该部分固定在品牌页内，否则登录页修改版式后品牌页预览无变化。
   */
  loginPage?: LoginPageConfig;
  height?: number;
}

/**
 * 缩小渲染的登录门户：直接复用 LoginShell，版式、Logo、标语、页脚与背景都是终端用户真正看到的那一套。
 *
 * 外壳包一层 ConfigProvider(resolveConsoleTheme(brand, mode))，否则预览里的按钮永远跟着控制台当前主题走，
 * 改主色看不出来。LoginShell 的根节点是 minHeight:100vh，所以用 transform 缩放 + overflow:hidden 取景，
 * 内容本身在垂直方向居中，取景框总能拍到表单区。
 *
 * <p>明暗基调取正在编辑的 colorScheme，预设取正在编辑的 themePreset，
 * 与门户共用 {@link buildConsoleTheme} 路径，保证预览与实际渲染一致。</p>
 */
function LoginPreview({ brand, loginPage, height = 520 }: LoginPreviewProps) {
  const mode = useMemo(() => themeModeOf(brand.colorScheme), [brand.colorScheme]);
  // inherit:false —— 嵌套 ConfigProvider 默认合并父级 token，断开继承后才仅按该品牌渲染，
  // 不会掺进控制台密度层或别处的覆盖
  const resolved = useMemo(() => resolveConsoleTheme(brand, mode), [brand, mode]);
  const theme = useMemo(() => ({ ...resolved.config, inherit: false as const }), [resolved]);
  const page = loginPage ?? FALLBACK_LOGIN_PAGE;
  const snapshot = page.config ?? {};

  return (
    <div style={{ height, overflow: 'hidden', position: 'relative', border: 'var(--nx-line-width, 1px) solid var(--nx-line)' }}>
      {/* 明暗作用域只加在内容层：外框是控制台的分隔线，不随预览变色。
          data-preset 使质感层（presets.css 中随状态变化的规则）也应用正在编辑的预设，
          而不是控制台当前预设，否则修改预设时预览只有 token 部分发生变化 */}
      <div
        data-preset={presetOf(brand.themePreset)}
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
              <Space orientation="vertical" size={12} style={{ width: '100%' }}>
                <Input size="large" placeholder="用户名 / 邮箱 / 手机号" readOnly />
                <Input.Password size="large" placeholder="口令" readOnly />
                <Button block type="primary" size="large">
                  {snapshot.submitButtonText || '登录'}
                </Button>
              </Space>
            </LoginShell>
          </ConfigProvider>
        </div>
      </div>
    </div>
  );
}

function ColorField({
  value,
  onChange,
}: {
  value?: string;
  onChange?: (hex: string) => void;
}) {
  return (
    <ColorPicker
      value={value ?? null}
      format="hex"
      disabledFormat
      showText
      onChange={(color) => onChange?.(color.toHexString())}
    />
  );
}

/**
 * 品牌配置：草稿 → 预览 → 发布 → 版本历史 → 回滚。
 *
 * 进入页面时先检查未发布草稿：存在则加载草稿并显式提示，否则管理员会误认为已保存的修改丢失。
 * 发布与回滚都会立即影响所有终端用户，一律二次确认，并且在有未保存修改时禁用发布，
 * 否则管理员会误认为发布的是当前屏幕内容，而实际发布的是上一份草稿。
 */
export default function BrandPage() {
  const { hasPermission } = useSession();
  const { reload: reloadConsoleBrand } = useBrand();
  const [form] = Form.useForm<BrandFormValues>();

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [values, setValues] = useState<BrandFormValues>({});
  const [draftVersion, setDraftVersion] = useState<ConfigVersion | null>(null);
  const [publishedAt, setPublishedAt] = useState<string | undefined>();
  const [assetUrls, setAssetUrls] = useState<Record<number, string>>({});
  const [versionsOpen, setVersionsOpen] = useState(false);
  const [previewOpen, setPreviewOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [importResult, setImportResult] = useState<Record<string, unknown> | null>(null);
  const [previewMode, setPreviewMode] = useState<'light' | 'dark'>('light');
  const [previewCtx, setPreviewCtx] = useState<PreviewContext | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [snapshot, setSnapshot] = useState<ConfigVersion | null>(null);
  const [leftId, setLeftId] = useState<number | undefined>();
  const [rightId, setRightId] = useState<number | undefined>();
  const [diff, setDiff] = useState<DiffRow[] | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);

  const canWrite = hasPermission('brand:write');
  const canPublish = hasPermission('brand:publish');

  const themeCatalog = useThemeCatalog();
  const radiusMax = themeCatalog.catalog?.radiusMax ?? MAX_BORDER_RADIUS;
  const [libraryOpen, setLibraryOpen] = useState(false);

  /**
   * 应用一套主题（内置预设或自建主题）。
   *
   * <p>整套换上而不是叠在上一套的残留值上：主题声明的字段全部覆盖，未声明的复位成默认。
   * 内置预设都不带字体族，所以选预设等于把字体清空；自建主题可以带字体，那就跟着换。</p>
   *
   * <p>themePreset 为关键项。观感主体（中性色阶、投影、描边宽度与各组件取值）来自前端按 code
   * 查得的完整 token 契约，而非这几个标量；仅写主色不写 code 时只有主色变化。
   * 自建主题存储其作者选定的底子 code，故取 themePreset 而非其自身 code。</p>
   *
   * <p>不修改 loginBackgroundAssetId：上传的背景图优先级高于背景值，预设无法覆盖。
   * 解绑该图等同于删除租户素材，故改为在面板提示背景图会覆盖主题背景，由运营决定是否清除。</p>
   */
  const applyPreset = useCallback((preset: ThemePreset) => {
    const patch: Partial<BrandFormValues> = {
      themePreset: preset.custom ? (preset.themePreset ?? 'mono') : preset.code,
      primaryColor: preset.primaryColor,
      secondaryColor: preset.secondaryColor,
      successColor: preset.successColor,
      warningColor: preset.warningColor,
      errorColor: preset.errorColor,
      colorScheme: preset.colorScheme,
      borderRadius: preset.borderRadius,
      fontFamily: preset.fontFamily ?? '',
      loginBackgroundType: preset.loginBackgroundType,
      loginBackgroundValue: preset.loginBackgroundValue ?? '',
    };
    form.setFieldsValue(patch);
    // setFieldsValue 不触发 onValuesChange，右侧预览与 dirty 标记都得在这里自己跟上
    setValues((previous) => ({ ...previous, ...patch }));
    setDirty(true);
  }, [form]);

  /** 存为主题时提交的身体：只取观感相关项，Logo / 文案 / 自定义 CSS 都不属于主题 */
  const themeBody = useMemo<ThemeBody>(() => ({
    themePreset: values.themePreset,
    primaryColor: values.primaryColor,
    secondaryColor: values.secondaryColor,
    successColor: values.successColor,
    warningColor: values.warningColor,
    errorColor: values.errorColor,
    colorScheme: values.colorScheme,
    borderRadius: values.borderRadius ?? undefined,
    fontFamily: values.fontFamily,
    loginBackgroundType: values.loginBackgroundType,
    loginBackgroundValue: values.loginBackgroundValue,
  }), [values]);

  const pickPrimary = useCallback((color: string) => {
    form.setFieldsValue({ primaryColor: color });
    setValues((previous) => ({ ...previous, primaryColor: color }));
    setDirty(true);
  }, [form]);

  /**
   * 登录页配置中的 LOGIN 配置，仅用于预览。
   *
   * 预览的版式与元素开关由登录页配置决定，品牌页修改的是品牌字段；不读取该配置时，
   * 租户在登录页把版式改为分栏后品牌页预览仍为居中卡片，两侧永久不一致。
   */
  const { options: loginOptions } = useLoginPage('LOGIN');
  const previewLoginPage = loginOptions?.loginPage;

  const versions = usePagedTable<ConfigVersion>(
    (query) => get<PageResult<ConfigVersion>>('/api/v1/brand/versions', query),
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

  /** 已发布配置与最新草稿一起取：草稿优先作为表单初值，同时用版本号提示"有未发布的修改" */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [entity, draft, latest] = await Promise.all([
        get<BrandEntity>('/api/v1/brand'),
        get<BrandEntity | null>('/api/v1/brand/draft/latest', undefined, { silent: true }),
        get<PageResult<ConfigVersion>>('/api/v1/brand/versions', { pageNum: 1, pageSize: 1 }, { silent: true }),
      ]);
      const source = draft ?? entity ?? {};
      const next = toFormValues(source);
      const ctx = await get<PreviewContext>('/api/v1/brand/preview', { draft: draft != null, mode: 'light' }, { silent: true })
        .catch(() => null);
      const urls: Record<number, string> = {};
      const logos = ctx?.logoUrls;
      const pairs: [number | undefined, string | undefined][] = [
        [next.logoLightAssetId ?? undefined, logos?.light],
        [next.logoDarkAssetId ?? undefined, logos?.dark],
        [next.faviconAssetId ?? undefined, logos?.favicon],
        [next.emailLogoAssetId ?? undefined, logos?.emailLogo],
        [next.loginBackgroundAssetId ?? undefined, logos?.loginBackground],
      ];
      pairs.forEach(([id, url]) => {
        if (id != null && url) {
          urls[id] = url;
        }
      });
      setAssetUrls(urls);
      setDraftVersion(draft == null ? null : (latest?.records?.[0] ?? null));
      setPublishedAt(textOf(entity?.updatedAt));
      form.resetFields();
      form.setFieldsValue(next);
      setValues(next);
      setDirty(false);
    } catch {
      // 拦截器已提示，页面保留空表单
    } finally {
      setLoading(false);
    }
  }, [form]);

  useEffect(() => {
    void load();
  }, [load]);

  // 有未保存修改时拦一下浏览器级的离开（刷新、关闭标签页）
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
    if (!previewOpen) {
      return;
    }
    setPreviewLoading(true);
    get<PreviewContext>('/api/v1/brand/preview', { draft: true, mode: previewMode })
      .then((ctx) => setPreviewCtx(ctx ?? null))
      .catch(() => setPreviewCtx(null))
      .finally(() => setPreviewLoading(false));
  }, [previewOpen, previewMode]);

  // 依赖里不放 reloadVersions：它的引用随页码变化，而翻页已由 usePagedTable 自己重拉，
  // 加入后每次翻页会发出两次请求
  useEffect(() => {
    if (versionsOpen) {
      void reloadVersions();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [versionsOpen]);

  const previewBrand = useMemo<BrandConfig>(() => {
    const footerLinks = parseJson(values.footerLinks, []) as FooterLink[];
    return {
      platformName: values.platformName,
      shortName: values.shortName,
      slogan: values.slogan,
      copyrightText: values.copyrightText,
      logoLightUrl: resolveUrl(values.logoLightAssetId),
      logoDarkUrl: resolveUrl(values.logoDarkAssetId),
      faviconUrl: resolveUrl(values.faviconAssetId),
      primaryColor: values.primaryColor,
      colorScheme: values.colorScheme,
      themePreset: blankToUndef(values.themePreset),
      // 语义色只经 cssVariables 到前端（BrandView 不单独下发这三项），所以预览要跟着
      // 编辑中的取值走，就得按 CssVariableCompiler 的同名键自己拼一份。漏了预设与这三项，
      // 右侧预览会一直停在基线：卡片选完只有左边表单变了，看不出整套换上去是什么样。
      cssVariables: {
        '--success-color': values.successColor ?? '',
        '--warning-color': values.warningColor ?? '',
        '--error-color': values.errorColor ?? '',
      },
      // 与 BrandService.effectiveLoginBackground 同一条规则：类型与取值成对给出。
      // 取到了背景图资源就一律按 IMAGE 下发，不能让手填的色值和素材地址各出一半，
      // 那会渲染出 background-image: url("#112233") —— 浏览器什么也画不出来。
      loginBackgroundType: resolveUrl(values.loginBackgroundAssetId)
        ? 'IMAGE'
        : blankToUndef(values.loginBackgroundType) ?? 'COLOR',
      loginBackgroundValue:
        resolveUrl(values.loginBackgroundAssetId) ?? blankToUndef(values.loginBackgroundValue),
      borderRadius: values.borderRadius ?? undefined,
      fontFamily: values.fontFamily,
      footerLinks: Array.isArray(footerLinks) ? footerLinks : [],
    };
  }, [values, resolveUrl]);

  const saveDraft = async () => {
    const valid = await form.validateFields().catch(() => null);
    if (!valid) {
      return;
    }
    setSaving(true);
    try {
      const created = await post<ConfigVersion>('/api/v1/brand/draft', toPayload(valid));
      toastSuccess(`草稿已保存为 v${created?.version ?? '?'}`);
      await load();
      await reloadVersions();
    } catch {
      // 拦截器已提示
    } finally {
      setSaving(false);
    }
  };

  const publish = async () => {
    try {
      await post<BrandEntity>('/api/v1/brand/publish', {});
      toastSuccess('已发布，终端用户与控制台立即生效');
      await reloadConsoleBrand();
      await load();
      await reloadVersions();
    } catch {
      // 拦截器已提示
    }
  };

  const rollback = async (version: number) => {
    try {
      await post<BrandEntity>('/api/v1/brand/rollback', { version });
      toastSuccess(`已回滚到 v${version}`);
      await reloadConsoleBrand();
      await load();
      await reloadVersions();
    } catch {
      // 拦截器已提示
    }
  };

  const exportConfig = async () => {
    try {
      const data = await get<Record<string, unknown>>('/api/v1/brand/export');
      // /export 返回的是 R<Map> 信封而不是文件流，因此在前端自己拼 Blob 下载
      const blob = new Blob([JSON.stringify(data ?? {}, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `nexusiam-brand-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      toastSuccess('已导出品牌与登录页配置');
    } catch {
      // 拦截器已提示
    }
  };

  const importConfig = async (file: File) => {
    try {
      const parsed = JSON.parse(await file.text()) as { brand?: Record<string, unknown>; loginPages?: unknown[] };
      const result = await post<Record<string, unknown>>('/api/v1/brand/import', {
        brand: parsed.brand,
        loginPages: parsed.loginPages,
      });
      setImportResult(result ?? {});
      toastSuccess('已导入为草稿，发布后生效');
      await load();
      await reloadVersions();
    } catch (error) {
      if (error instanceof SyntaxError) {
        toastError('文件不是合法的 JSON');
      }
    }
  };

  const loadDiff = async () => {
    if (leftId == null || rightId == null) {
      return;
    }
    setDiffLoading(true);
    try {
      setDiff(await get<DiffRow[]>('/api/v1/brand/diff', { leftVersionId: leftId, rightVersionId: rightId }));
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
      render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={VERSION_STATE_MAP} />,
    },
    { title: '说明', dataIndex: 'changeNote', width: 180, render: (value: unknown) => textOf(value) ?? <span className="nx-faint">-</span> },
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
      render: (_: unknown, record: ConfigVersion) => (
        <Space size={2}>
          <Button type="link" size="small" onClick={() => setSnapshot(record)}>
            快照
          </Button>
          {canPublish ? (
            <ConfirmAction
              title={`回滚到 v${record.version}？`}
              description="回滚即把该版本重新发布，所有终端用户与控制台会立即切换到该品牌配置。"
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
    { title: '字段', dataIndex: 'field', width: 170, render: (value: unknown) => <span className="nx-mono">{textOf(value)}</span> },
    {
      title: '变更',
      dataIndex: 'changeType',
      width: 90,
      render: (value: unknown) => <StatusTag value={textOf(value)} map={DIFF_TYPE_MAP} />,
    },
    { title: '左侧版本', dataIndex: 'left', render: (value: unknown) => <span className="nx-mono" style={{ wordBreak: 'break-all' }}>{renderDiffValue(value)}</span> },
    { title: '右侧版本', dataIndex: 'right', render: (value: unknown) => <span className="nx-mono" style={{ wordBreak: 'break-all' }}>{renderDiffValue(value)}</span> },
  ];

  const versionOptions = versions.records.map((item) => ({
    label: `v${item.version} · ${VERSION_STATE_MAP[item.state ?? '']?.text ?? item.state ?? '-'}`,
    value: item.id,
  }));

  return (
    <PageContainer
      title="品牌配置"
      description="平台名称、Logo、配色与页脚文案。修改先落草稿，发布后终端用户的登录门户与本控制台同时生效。"
      extra={
        <Hint>
          {draftVersion ? `未发布草稿 v${draftVersion.version}` : publishedAt ? `已发布配置更新于 ${formatTime(publishedAt)}` : '尚未发布过配置'}
        </Hint>
      }
    >
      {draftVersion ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          title={`当前加载的是未发布的草稿 v${draftVersion.version}`}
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
            onConfirm={() => load()}
          >
            放弃修改
          </ConfirmAction>
        ) : null}
        <ConfirmAction
          title="发布该草稿？"
          description={
            draftVersion
              ? `将把 v${draftVersion.version} 立即发布给所有终端用户，登录门户与控制台会同时换上新品牌。`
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
        <Button onClick={() => setPreviewOpen(true)}>服务端预览</Button>
        <Button onClick={() => setVersionsOpen(true)}>版本历史</Button>
        <Button onClick={() => void exportConfig()}>导出</Button>
        {canWrite ? <Button onClick={() => setImportOpen(true)}>导入</Button> : null}
      </Toolbar>

      <Row gutter={16}>
        <Col xs={24} xl={14}>
          <Form
            form={form}
            layout="vertical"
            disabled={loading}
            onValuesChange={(_: unknown, all: BrandFormValues) => {
              setValues(all);
              setDirty(true);
            }}
          >
            {/*
              预设由观感卡片 setFieldsValue 写入，没有可见输入控件，但仍必须注册：
              validateFields() 只返回已注册字段，缺这一项时保存会把 themePreset 静默丢成空串，
              选好的预设在提交那一刻回到基线。
            */}
            <Form.Item name="themePreset" hidden>
              <Input />
            </Form.Item>
            <SectionPanel title="基础信息" description="平台名称、标语、版权与页脚链接的唯一来源；登录门户、控制台顶栏与浏览器标题均使用该配置">
              <Row gutter={16}>
                <Col span={12}>
                  <Form.Item name="platformName" label="平台名称" rules={[{ max: 128, message: '不超过 128 个字符' }]}>
                    <Input placeholder="NexusIAM" allowClear />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="shortName" label="简称" rules={[{ max: 64, message: '不超过 64 个字符' }]}>
                    <Input placeholder="用于窄屏与邮件标题" allowClear />
                  </Form.Item>
                </Col>
                <Col span={24}>
                  <Form.Item name="slogan" label="标语 / 副标题" rules={[{ max: 255, message: '不超过 255 个字符' }]}>
                    <Input placeholder="登录页标题下方的简短说明" allowClear />
                  </Form.Item>
                </Col>
                <Col span={24}>
                  <Form.Item name="copyrightText" label="版权与备案信息" rules={[{ max: 255, message: '不超过 255 个字符' }]}>
                    <Input placeholder="© 2026 某某科技有限公司 · 京 ICP 备 00000000 号" allowClear />
                  </Form.Item>
                </Col>
              </Row>
            </SectionPanel>

            <SectionPanel
              title="标识图片"
              description="上传后写入文件资产，品牌配置里保存的是资源 ID；亮色与暗色两张 Logo 由登录门户和控制台顶栏按当前明暗基调自动切换"
            >
              <Row gutter={16}>
                <Col span={12}>
                  <Form.Item name="logoLightAssetId" label="Logo（亮色背景用）">
                    <AssetImageUpload
                      purpose="BRAND_LOGO_LIGHT"
                      spec={IMAGE_SPECS.LOGO}
                      canUpload={hasPermission('asset:write')}
                      url={resolveUrl(values.logoLightAssetId)}
                      onUploaded={registerAssetUrl}
                    />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="logoDarkAssetId" label="Logo（暗色背景用）">
                    <AssetImageUpload
                      purpose="BRAND_LOGO_DARK"
                      spec={IMAGE_SPECS.LOGO}
                      canUpload={hasPermission('asset:write')}
                      url={resolveUrl(values.logoDarkAssetId)}
                      onUploaded={registerAssetUrl}
                    />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="faviconAssetId" label="浏览器图标 favicon">
                    <AssetImageUpload
                      purpose="BRAND_FAVICON"
                      spec={IMAGE_SPECS.FAVICON}
                      canUpload={hasPermission('asset:write')}
                      url={resolveUrl(values.faviconAssetId)}
                      onUploaded={registerAssetUrl}
                    />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="emailLogoAssetId" label="邮件 Logo">
                    <AssetImageUpload
                      purpose="BRAND_EMAIL_LOGO"
                      spec={IMAGE_SPECS.EMAIL_LOGO}
                      canUpload={hasPermission('asset:write')}
                      url={resolveUrl(values.emailLogoAssetId)}
                      onUploaded={registerAssetUrl}
                    />
                  </Form.Item>
                </Col>
              </Row>
            </SectionPanel>

            <SectionPanel
              title="控制台主题预设"
              description="15 套内置预设，整套换上 Design Token 契约与品牌标量（配色、明暗、圆角、登录背景）。管理员发布的自建主题排在最后两节。应用后需保存草稿并发布才生效"
              extra={<Button onClick={() => setLibraryOpen(true)}>主题库</Button>}
            >
              <ThemePresetPicker
                catalog={themeCatalog.catalog}
                loading={themeCatalog.loading}
                error={themeCatalog.error}
                onRetry={themeCatalog.reload}
                current={{
                  themePreset: values.themePreset,
                  primaryColor: values.primaryColor,
                  colorScheme: values.colorScheme,
                  borderRadius: values.borderRadius,
                }}
                disabled={loading}
                onApply={applyPreset}
              />
              {values.loginBackgroundAssetId != null ? (
                <div style={{ marginTop: 8 }}>
                  <Hint>已上传登录背景图，它的优先级高于背景值，会盖住主题的背景。要让主题背景生效，请先在下方清除背景图。</Hint>
                </div>
              ) : null}
            </SectionPanel>

            <SectionPanel
              title="品牌色与形状"
              description="这三项覆盖在上方预设之上，发布后控制台与登录门户一起变。改了主色或圆角，预设卡片会标出「已改配色」；再点一次那张卡片即可整套复位"
            >
              <Row gutter={16}>
                <Col span={8}>
                  <Form.Item
                    name="primaryColor"
                    label="主色"
                    rules={[HEX_RULE]}
                    tooltip="只驱动交互与选中态：主按钮、链接、聚焦描边，以及登录方式 / 语言切换这类页签的选中底色。品牌色压在面板上拉不开对比时，文字与下划线退回近黑"
                  >
                    <ColorField />
                  </Form.Item>
                  <PrimarySwatches
                    swatches={themeCatalog.catalog?.swatches ?? []}
                    value={values.primaryColor}
                    disabled={loading}
                    onPick={pickPrimary}
                  />
                </Col>
                <Col span={8}>
                  <Form.Item name="borderRadius" label="圆角（px）" tooltip={`取值 0-${radiusMax}，控制台与登录门户共用`}>
                    <InputNumber min={0} max={radiusMax} style={{ width: '100%' }} />
                  </Form.Item>
                </Col>
                <Col span={8}>
                  <Form.Item name="fontFamily" label="字体族" tooltip="留空使用系统默认字体栈">
                    <Input placeholder='"HarmonyOS Sans", "PingFang SC"' allowClear />
                  </Form.Item>
                </Col>
              </Row>
            </SectionPanel>

            <SectionPanel
              title="登录门户配色与背景"
              description="成功 / 警告 / 错误三色同时驱动控制台的语义组件与登录页；辅助色只用于登录页的次要文字。背景类型与背景值是登录背景的唯一来源，登录页配置里的那两项只是这里的只读副本"
            >
              <Row gutter={16}>
                <Col span={8}>
                  <Form.Item
                    name="colorScheme"
                    label="配色方案"
                    tooltip="暗色方案下登录门户与控制台顶栏会切到暗色 Logo；跟随系统按亮色处理，不随访客机器的系统设置变化"
                  >
                    <Select options={COLOR_SCHEME_OPTIONS} />
                  </Form.Item>
                </Col>
                <Col span={8}>
                  <Form.Item name="secondaryColor" label="辅助色" rules={[HEX_RULE]}>
                    <ColorField />
                  </Form.Item>
                </Col>
                <Col span={8}>
                  <Form.Item name="successColor" label="成功色" rules={[HEX_RULE]}>
                    <ColorField />
                  </Form.Item>
                </Col>
                <Col span={8}>
                  <Form.Item name="warningColor" label="警告色" rules={[HEX_RULE]}>
                    <ColorField />
                  </Form.Item>
                </Col>
                <Col span={8}>
                  <Form.Item name="errorColor" label="错误色" rules={[HEX_RULE]}>
                    <ColorField />
                  </Form.Item>
                </Col>
                <Col span={8}>
                  <Form.Item
                    name="loginBackgroundType"
                    label="登录页背景类型"
                    tooltip="纯色与渐变取上面的背景值；选图片时取下面上传的背景图，上传了背景图时这一项会被强制按图片处理"
                  >
                    <Select options={BACKGROUND_TYPE_OPTIONS} />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item
                    name="loginBackgroundValue"
                    label="背景值"
                    tooltip="纯色填 HEX，渐变填完整的 CSS 背景值；上传了下面的背景图时这一项不生效"
                  >
                    <Input placeholder="#f5f5f5 或 linear-gradient(135deg, #1677ff, #0b1f3a)" allowClear />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item name="loginBackgroundAssetId" label="背景图（上传）" tooltip="配了背景图就一律按图片渲染，优先于背景值">
                    <AssetImageUpload
                      purpose="BRAND_LOGIN_BG"
                      spec={IMAGE_SPECS.LOGIN_BACKGROUND}
                      objectFit="cover"
                      canUpload={hasPermission('asset:write')}
                      url={resolveUrl(values.loginBackgroundAssetId)}
                      onUploaded={registerAssetUrl}
                    />
                  </Form.Item>
                </Col>
              </Row>
            </SectionPanel>

            <SectionPanel title="页脚链接" description="登录门户页脚渲染的链接，JSON 数组，留空表示不显示链接">
              <Form.Item
                name="footerLinks"
                label="链接列表"
                rules={[jsonRule('页脚链接', 'array')]}
                style={{ marginBottom: 0 }}
              >
                <Input.TextArea
                  rows={4}
                  className="nx-mono"
                  placeholder='[{"text":"帮助中心","url":"https://help.example.com","target":"_blank"}]'
                />
              </Form.Item>
            </SectionPanel>

            <SectionPanel
              title="高级自定义"
              description="主题令牌会编译成 CSS 变量写进页面；自定义 CSS 会注入登录门户，下面两个脚本类字段只存库、只随公开品牌接口下发，本平台的页面一律不注入它们，各项理由见字段下方说明"
            >
              <Row gutter={16}>
                <Col span={24}>
                  <Form.Item
                    name="themeTokens"
                    label="主题令牌（JSON）"
                    tooltip="键即 CSS 变量名（可省略 -- 前缀）。它覆盖预设与品牌色投影出来的同名变量，但不改 antd 组件内部的 Design Token —— 想整套换观感请用上方预设，想微调外壳颜色用这里"
                    extra="写在这里的键优先级最高：控制台与登录门户的根节点上，同名变量以该配置为准。例如 --nx-line 改分隔线、--nx-radius 改手写外壳的圆角。antd 组件自己的取值仍由预设与品牌色决定，不受这里影响。"
                    rules={[jsonRule('主题令牌', 'object')]}
                  >
                    <Input.TextArea rows={3} className="nx-mono" placeholder='{"--nx-line":"#dddddd"}' />
                  </Form.Item>
                </Col>
                <Col span={24}>
                  <Form.Item
                    name="customCss"
                    label="自定义 CSS（登录门户生效）"
                    extra="注入登录门户：登录页、注册页，以及服务端渲染的同意页与授权错误页（找回密码、两步验证是登录页内的步骤，随登录页一起生效）。它排在「登录页配置 → 高级自定义 → 自定义 CSS」之前，两处配置同一条规则时，更具体的页面级配置会覆盖此处。控制台不注入该段。"
                  >
                    <Input.TextArea rows={4} className="nx-mono" />
                  </Form.Item>
                </Col>
                <Col span={24}>
                  <Form.Item
                    name="customHeadHtml"
                    label="自定义 head HTML（不执行）"
                    extra="平台不会把这段 HTML 写进任何页面：在收集口令的页面上运行自定义内容，等于把凭据钓鱼能力交给任何拿到 brand:write 的人，因此刻意不注入。保留这个字段只为了自建门户能一次取到全套品牌配置。"
                  >
                    <Input.TextArea rows={3} className="nx-mono" />
                  </Form.Item>
                </Col>
                <Col span={24}>
                  <Form.Item
                    name="customJs"
                    label="自定义 JS（不执行）"
                    extra="同上，只保存并随接口下发；不注入、不执行。要改门户样式，请填上面那格自定义 CSS，或「登录页配置 → 高级自定义 → 自定义 CSS」。"
                  >
                    <Input.TextArea rows={3} className="nx-mono" />
                  </Form.Item>
                </Col>
                <Col span={24}>
                  <Form.Item
                    name="changeNote"
                    label="本次修改说明"
                    style={{ marginBottom: 0 }}
                    rules={[{ max: 512, message: '不超过 512 个字符' }]}
                  >
                    <Input placeholder="会记录在版本历史里，便于日后回滚时辨认" allowClear />
                  </Form.Item>
                </Col>
              </Row>
            </SectionPanel>
          </Form>
        </Col>

        <Col xs={24} xl={10} style={{ position: 'sticky', top: 16, alignSelf: 'flex-start' }}>
          <SectionPanel
            title="实时预览"
            description="背景、Logo、配色由左侧表单值驱动，版式与元素开关取自登录页配置中的 LOGIN 配置；不是截图"
            extra={<Hint>缩放 60% · 明暗基调跟随 colorScheme</Hint>}
          >
            <LoginPreview brand={previewBrand} loginPage={previewLoginPage} />
            <div style={{ marginTop: 10 }}>
              <KeyValue
                columns={2}
                items={[
                  { label: '主色', value: <span className="nx-mono">{values.primaryColor || '-'}</span> },
                  { label: '圆角', value: `${values.borderRadius ?? 2}px` },
                  { label: '配色方案', value: values.colorScheme || 'LIGHT' },
                  { label: '页脚链接数', value: (parseJson(values.footerLinks, []) as unknown[]).length },
                ]}
              />
            </div>
          </SectionPanel>
        </Col>
      </Row>

      <Drawer
        title="服务端预览（草稿态）"
        size={920}
        open={previewOpen}
        onClose={() => setPreviewOpen(false)}
        destroyOnHidden
      >
        <Toolbar>
          <Segmented
            value={previewMode}
            onChange={(mode) => setPreviewMode(mode as 'light' | 'dark')}
            options={[
              { label: '亮色', value: 'light' },
              { label: '暗色', value: 'dark' },
            ]}
          />
          <div style={{ flex: 1 }} />
          <Hint>
            {previewCtx?.fromDraft ? '取的是最新草稿' : '没有草稿，取的是已发布配置'} · 资源 URL 与 CSS 变量都由后端解析
          </Hint>
        </Toolbar>
        {previewCtx ? (
          <>
            <LoginPreview brand={brandFromSnapshot(previewCtx.brand ?? {}, previewCtx.logoUrls)} loginPage={previewLoginPage} />
            <div style={{ marginTop: 14 }}>
              <Hint>发布后注入登录门户 :root 的 CSS 变量</Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={previewCtx.cssVariables ?? {}} maxHeight={260} />
              </div>
            </div>
          </>
        ) : (
          <Hint>{previewLoading ? '加载中…' : '预览上下文获取失败'}</Hint>
        )}
      </Drawer>

      <Drawer title="版本历史" size={960} open={versionsOpen} onClose={() => setVersionsOpen(false)} destroyOnHidden>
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
            <Hint>
              {diff.length === 0 ? '两个版本的内容完全一致' : `共 ${diff.length} 处差异（左 → 右）`}
            </Hint>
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
        <DataTable<ConfigVersion>
          source={versions}
          columns={versionColumns}
        />
      </Drawer>

      <ThemeLibraryDrawer
        open={libraryOpen}
        onClose={() => setLibraryOpen(false)}
        entries={themeCatalog.library}
        loading={themeCatalog.loading}
        error={themeCatalog.error}
        onRetry={themeCatalog.reload}
        current={themeBody}
        currentLoading={loading}
        onLoad={applyPreset}
        onChanged={themeCatalog.reload}
      />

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

      <Modal
        title="导入品牌配置"
        open={importOpen}
        onCancel={() => {
          setImportOpen(false);
          setImportResult(null);
        }}
        footer={<Button onClick={() => { setImportOpen(false); setImportResult(null); }}>关闭</Button>}
        destroyOnHidden
      >
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 14 }}
          title="导入只会生成草稿"
          description="选择「导出」得到的 JSON 文件，其中的 brand 与 loginPages 会分别落成本租户的最新草稿，确认无误后再发布。"
        />
        <Upload
          accept=".json,application/json"
          showUploadList={false}
          beforeUpload={(file) => {
            void importConfig(file);
            return false;
          }}
        >
          <Button icon={<UploadOutlined />}>选择 JSON 文件</Button>
        </Upload>
        {importResult ? (
          <div style={{ marginTop: 14 }}>
            <JsonBlock value={importResult} maxHeight={200} />
          </div>
        ) : null}
      </Modal>
    </PageContainer>
  );
}

function renderDiffValue(value: unknown): string {
  if (value == null) {
    return '-';
  }
  return typeof value === 'string' ? value : JSON.stringify(value);
}
