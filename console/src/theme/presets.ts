import { theme as antdTheme, type ThemeConfig } from 'antd';

/**
 * 内置预设的完整 Design Token 契约：1332 个键（487 全局 + 845 组件级），适用版本 antd 6.7.5。
 *
 * 组件级 token 必须与全局 token 一并给出：预设的观感主要来自 `components.Layout`
 * （bodyBg / siderBg / headerBg / triggerBg）与 `components.Menu`（itemBg /
 * subMenuItemBg / activeBarBorderWidth）。桃粉预设的全局 token 只有 2 个键，粉色全部位于
 * Layout 与 Menu 上；只给全局 token 会使所有预设外观趋同。
 *
 * `v4` 的算法差值（38 个键）已等价烘焙为显式 token，解析结果与算法输出一致，无额外运行时依赖。
 *
 * **暗色算法会改写主色**：`geek` 种子 #39ff14 经 darkAlgorithm 派生后 `colorPrimary` 是
 * #33dc14（`dark` 同理，#1677ff → #1668dc）。后端目录存的是解析后那个值，两侧必须同口径，
 * 否则「租户是否自定义过主色」会永远判成已自定义。
 *
 * 本文件只管视觉契约。名称、分类、描述与品牌标量由后端 BrandThemeCatalog 经
 * /api/v1/brand/themes/library 下发，展示元数据只有一处真值。
 *
 * 契约**不落库**：库里只存预设 code，完整 token 由前端按 code 查表。发布主题快照因此不含
 * themeTokens / customCss / customJs，管理员发布的主题无法成为 CSS/JS 注入通道。
 */
export type PresetId =
  | 'mono'
  | 'antd'
  | 'dark'
  | 'v4'
  | 'serene'
  | 'shadcn'
  | 'lobe'
  | 'mui'
  | 'bootstrap'
  | 'lark'
  | 'blossom'
  | 'glass'
  | 'cartoon'
  | 'illustration'
  | 'geek';

/** 出厂基线：中性灰阶、零圆角、无投影，与平台默认观感完全一致。 */
export const DEFAULT_PRESET: PresetId = 'mono';

/**
 * 组件级 token 用宽松记录类型承载，而不是 antd 的 ComponentTokenMap：
 * 按当前类型定义裁一遍会静默丢掉类型尚未声明但运行时会消费的键。
 * 845 个组件级键与 487 个全局键均已在 antd 6.7.5 上核对过消费点。
 */
type ComponentTokens = Record<string, Record<string, string | number | boolean>>;

const CONTRACTS: Record<PresetId, { algorithm: ThemeConfig['algorithm']; token?: Record<string, string | number | boolean>; components?: ComponentTokens }> = {
  'mono': {
    algorithm: antdTheme.defaultAlgorithm,
  },
  // 简约黑白 · mono · 主色 #111111 · 圆角 2 · LIGHT
  'antd': {
    algorithm: antdTheme.defaultAlgorithm,
  },
  // 拂晓蓝 · antd · 主色 #1677ff · 圆角 6 · LIGHT
  'dark': {
    algorithm: antdTheme.darkAlgorithm,
  },
  // 暗色 · dark · 主色 #1668dc · 圆角 6 · DARK
  'v4': {
    algorithm: antdTheme.defaultAlgorithm,
    token: {
      borderRadius: 2, colorPrimary: '#1890ff', colorLink: '#1890ff', wireframe: true,
      colorText: 'rgba(0, 0, 0, 0.85)', colorTextSecondary: 'rgba(0, 0, 0, 0.45)',
      colorTextTertiary: 'rgba(0, 0, 0, 0.45)', colorTextQuaternary: 'rgba(0, 0, 0, 0.25)',
      colorFill: 'rgba(0, 0, 0, 0.06)', colorFillSecondary: 'rgba(0, 0, 0, 0.04)',
      colorFillTertiary: 'rgba(0, 0, 0, 0.03)', colorFillQuaternary: 'rgba(0, 0, 0, 0.02)',
      colorBgSolid: 'rgb(0, 0, 0)', colorBgSolidHover: 'rgba(0, 0, 0, 0.75)',
      colorBgSolidActive: 'rgba(0, 0, 0, 0.95)', colorBgSpotlight: 'rgba(0, 0, 0, 0.85)',
      colorSuccessHover: '#73d13d', colorWarningHover: '#ffc53d', colorInfoHover: '#4096ff',
      colorLinkHover: '#69c0ff', colorLinkActive: '#096dd9', colorBgMask: 'rgba(0, 0, 0, 0.45)',
      colorFillContent: 'rgba(0, 0, 0, 0.04)', colorFillContentHover: 'rgba(0, 0, 0, 0.06)',
      colorFillAlter: 'rgba(0, 0, 0, 0.02)', colorBgContainerDisabled: 'rgba(0, 0, 0, 0.03)',
      colorTextPlaceholder: 'rgba(0, 0, 0, 0.25)', colorTextDisabled: 'rgba(0, 0, 0, 0.25)',
      colorTextHeading: 'rgba(0, 0, 0, 0.85)', colorTextLabel: 'rgba(0, 0, 0, 0.45)',
      colorTextDescription: 'rgba(0, 0, 0, 0.45)', colorBgTextHover: 'rgba(0, 0, 0, 0.04)',
      colorBgTextActive: 'rgba(0, 0, 0, 0.06)', colorIcon: 'rgba(0, 0, 0, 0.45)',
      colorIconHover: 'rgba(0, 0, 0, 0.85)', controlItemBgHover: 'rgba(0, 0, 0, 0.03)',
      controlItemBgActiveDisabled: 'rgba(0, 0, 0, 0.06)',
      controlTmpOutline: 'rgba(0, 0, 0, 0.02)',
    },
    components: {
      Menu: {
        itemBorderRadius: 0, subMenuItemBorderRadius: 0, itemHoverColor: '#1890ff',
        itemSelectedColor: '#1890ff', itemSelectedBg: '#e6f7ff', activeBarWidth: 3,
        itemMarginInline: 0, itemHoverBg: 'transparent', activeBarBorderWidth: 0,
        itemBg: 'transparent', subMenuItemBg: 'transparent',
      },
      Layout: {
        bodyBg: '#f0f2f5', footerBg: '#f0f2f5', headerBg: '#001529', headerColor: '#ffffff',
        siderBg: '#ffffff', triggerBg: '#e6f4ff', triggerColor: '#000000d9',
      },
      Progress: {
        circleTextColor: '#000000d9', defaultColor: '#1890ff', remainingColor: '#f5f5f5',
      },
    },
  },
  // 晴空蓝 · v4 · 主色 #1890ff · 圆角 2 · LIGHT
  'serene': {
    algorithm: antdTheme.defaultAlgorithm,
    token: {
      colorPrimary: '#312721', colorSuccess: '#49795d', colorWarning: '#cc9433',
      colorError: '#be4237', colorInfo: '#507395', colorTextBase: '#2a231d',
      colorBgBase: '#f8f6f2', colorPrimaryBg: '#f3efe8', colorPrimaryBgHover: '#ebe7e0',
      colorPrimaryBorder: '#d9d0c6', colorPrimaryBorderHover: '#c7a56b',
      colorPrimaryHover: '#3f342d', colorPrimaryActive: '#221c18', colorPrimaryText: '#312721',
      colorPrimaryTextHover: '#3f342d', colorPrimaryTextActive: '#221c18',
      colorSuccessBg: '#eef5f0', colorSuccessBgHover: '#e0ebe4', colorSuccessBorder: '#b8d4c3',
      colorSuccessBorderHover: '#8fb9a0', colorSuccessHover: '#3d6a4f',
      colorSuccessActive: '#335a43', colorSuccessText: '#49795d',
      colorSuccessTextHover: '#3d6a4f', colorSuccessTextActive: '#335a43',
      colorWarningBg: '#faf5eb', colorWarningBgHover: '#f3e8d4', colorWarningBorder: '#e8d4a8',
      colorWarningBorderHover: '#d9bc7a', colorWarningHover: '#b87f2a',
      colorWarningActive: '#9a6922', colorWarningText: '#cc9433',
      colorWarningTextHover: '#b87f2a', colorWarningTextActive: '#9a6922',
      colorErrorBg: '#faf0ee', colorErrorBgHover: '#f5e0dc', colorErrorBorder: '#e8b5ae',
      colorErrorBorderHover: '#d98f84', colorErrorHover: '#a8382f', colorErrorActive: '#8f2f27',
      colorErrorText: '#be4237', colorErrorTextHover: '#a8382f', colorErrorTextActive: '#8f2f27',
      colorInfoBg: '#eef2f6', colorInfoBgHover: '#e0e8ef', colorInfoBorder: '#b8c9d9',
      colorInfoBorderHover: '#8fa8be', colorInfoHover: '#426178', colorInfoActive: '#365263',
      colorInfoText: '#507395', colorInfoTextHover: '#426178', colorInfoTextActive: '#365263',
      colorText: '#2a231d', colorTextSecondary: '#766a60', colorTextTertiary: '#9a8f84',
      colorTextQuaternary: '#c4bab0', colorTextDisabled: '#c4bab0', colorBgContainer: '#fcfaf8',
      colorBgElevated: '#fcfaf8', colorBgLayout: '#f8f6f2',
      colorBgSpotlight: 'rgba(42, 35, 29, 0.85)', colorBgMask: 'rgba(42, 35, 29, 0.45)',
      colorBorder: '#e2dcd5', colorBorderSecondary: '#eeebe7',
      fontFamily: '\'Inter\', -apple-system, BlinkMacSystemFont, \'Segoe UI\', sans-serif',
      fontSize: 14, lineHeight: 1.6, borderRadius: 4, borderRadiusXS: 2, borderRadiusSM: 4,
      borderRadiusLG: 6, padding: 16, paddingSM: 12, paddingLG: 24, margin: 16, marginSM: 12,
      marginLG: 24,
      boxShadow: '0 1px 2px rgba(42, 35, 29, 0.04), 0 8px 24px -12px rgba(42, 35, 29, 0.08)',
      boxShadowSecondary: '0 2px 4px rgba(42, 35, 29, 0.05), 0 24px 48px -16px rgba(42, 35, 29, 0.14)',
      motionDurationMid: '0.3s', motionEaseInOut: 'ease',
    },
    components: {
      Button: {
        primaryShadow: 'none', defaultShadow: 'none', dangerShadow: 'none',
        defaultBorderColor: '#e2dcd5', defaultColor: '#2a231d', defaultBg: '#fcfaf8',
        defaultHoverBg: '#f8f6f2', defaultHoverBorderColor: '#d9d0c6',
        defaultHoverColor: '#2a231d', defaultActiveBg: '#ebe7e0',
        defaultActiveBorderColor: '#d9d0c6', borderRadius: 4, fontWeight: 500,
      },
      Input: {
        activeShadow: 'none', hoverBorderColor: '#c7a56b', activeBorderColor: '#312721',
        borderRadius: 4, colorBgContainer: '#fcfaf8',
      },
      Select: {
        optionSelectedBg: '#f3efe8', optionActiveBg: '#f8f6f2', optionSelectedFontWeight: 500,
        borderRadius: 4,
      },
      Layout: {
        bodyBg: '#f8f6f2', footerBg: '#f8f6f2', headerBg: '#fcfaf8', headerColor: '#2a231d',
        siderBg: '#2c241c', lightSiderBg: '#2c241c', triggerBg: '#3c332a',
        triggerColor: '#e8e2d9',
      },
      Menu: {
        activeBarWidth: 0, activeBarBorderWidth: 0, itemBg: 'transparent',
        subMenuItemBg: 'transparent', itemColor: 'rgba(232, 226, 217, 0.7)',
        itemHoverColor: '#e8e2d9', itemSelectedColor: '#ebe4d8',
        subMenuItemSelectedColor: 'rgba(232, 226, 217, 0.7)',
        itemHoverBg: 'rgba(60, 51, 42, 0.4)', itemSelectedBg: '#3c332a', itemBorderRadius: 0,
        itemMarginInline: 12, itemHeight: 40,
      },
      Card: {
        borderRadiusLG: 4,
      },
      Modal: {
        borderRadiusLG: 6,
      },
      Alert: {
        borderRadiusLG: 4,
      },
      Progress: {
        circleTextColor: '#2a231d', defaultColor: '#312721',
        remainingColor: 'rgba(49, 39, 33, 0.08)',
      },
      Switch: {
        trackHeight: 22, trackMinWidth: 44,
      },
      Checkbox: {
        borderRadiusSM: 2,
      },
      Slider: {
        trackBg: '#ebe7e0', trackHoverBg: '#e2dcd5', handleColor: '#c7a56b', railSize: 4,
      },
      Notification: {
        colorSuccessBg: '#eef5f0', colorErrorBg: '#faf0ee', colorInfoBg: '#eef2f6',
        colorWarningBg: '#faf5eb',
      },
      Table: {
        headerBg: '#f3efe8', headerColor: '#766a60', borderColor: '#e2dcd5',
      },
    },
  },
  // 暖棕 · serene · 主色 #312721 · 圆角 4 · LIGHT
  'shadcn': {
    algorithm: antdTheme.defaultAlgorithm,
    token: {
      colorPrimary: '#262626', colorSuccess: '#22c55e', colorWarning: '#f97316',
      colorError: '#ef4444', colorInfo: '#262626', colorTextBase: '#262626',
      colorBgBase: '#ffffff', colorPrimaryBg: '#f5f5f5', colorPrimaryBgHover: '#e5e5e5',
      colorPrimaryBorder: '#d4d4d4', colorPrimaryBorderHover: '#a3a3a3',
      colorPrimaryHover: '#404040', colorPrimaryActive: '#171717', colorPrimaryText: '#262626',
      colorPrimaryTextHover: '#404040', colorPrimaryTextActive: '#171717',
      colorSuccessBg: '#f0fdf4', colorSuccessBgHover: '#dcfce7', colorSuccessBorder: '#bbf7d0',
      colorSuccessBorderHover: '#86efac', colorSuccessHover: '#16a34a',
      colorSuccessActive: '#15803d', colorSuccessText: '#16a34a',
      colorSuccessTextHover: '#16a34a', colorSuccessTextActive: '#15803d',
      colorWarningBg: '#fff7ed', colorWarningBgHover: '#fed7aa', colorWarningBorder: '#fdba74',
      colorWarningBorderHover: '#fb923c', colorWarningHover: '#ea580c',
      colorWarningActive: '#c2410c', colorWarningText: '#ea580c',
      colorWarningTextHover: '#ea580c', colorWarningTextActive: '#c2410c',
      colorErrorBg: '#fef2f2', colorErrorBgHover: '#fecaca', colorErrorBorder: '#fca5a5',
      colorErrorBorderHover: '#f87171', colorErrorHover: '#dc2626', colorErrorActive: '#b91c1c',
      colorErrorText: '#dc2626', colorErrorTextHover: '#dc2626', colorErrorTextActive: '#b91c1c',
      colorInfoBg: '#f5f5f5', colorInfoBgHover: '#e5e5e5', colorInfoBorder: '#d4d4d4',
      colorInfoBorderHover: '#a3a3a3', colorInfoHover: '#404040', colorInfoActive: '#171717',
      colorInfoText: '#262626', colorInfoTextHover: '#404040', colorInfoTextActive: '#171717',
      colorText: '#262626', colorTextSecondary: '#525252', colorTextTertiary: '#737373',
      colorTextQuaternary: '#a3a3a3', colorTextDisabled: '#a3a3a3', colorBgContainer: '#ffffff',
      colorBgElevated: '#ffffff', colorBgLayout: '#fafafa',
      colorBgSpotlight: 'rgba(38, 38, 38, 0.85)', colorBgMask: 'rgba(38, 38, 38, 0.45)',
      colorBorder: '#e5e5e5', colorBorderSecondary: '#f5f5f5', borderRadius: 10,
      borderRadiusXS: 2, borderRadiusSM: 6, borderRadiusLG: 14, padding: 16, paddingSM: 12,
      paddingLG: 24, margin: 16, marginSM: 12, marginLG: 24,
      boxShadow: '0 1px 3px 0 rgba(0, 0, 0, 0.1), 0 1px 2px -1px rgba(0, 0, 0, 0.1)',
      boxShadowSecondary: '0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -2px rgba(0, 0, 0, 0.1)',
    },
    components: {
      Button: {
        primaryShadow: 'none', defaultShadow: 'none', dangerShadow: 'none',
        defaultBorderColor: '#e4e4e7', defaultColor: '#18181b', defaultBg: '#ffffff',
        defaultHoverBg: '#f4f4f5', defaultHoverBorderColor: '#d4d4d8',
        defaultHoverColor: '#18181b', defaultActiveBg: '#e4e4e7',
        defaultActiveBorderColor: '#d4d4d8', borderRadius: 6,
      },
      Input: {
        activeShadow: 'none', hoverBorderColor: '#a1a1aa', activeBorderColor: '#18181b',
        borderRadius: 6,
      },
      Select: {
        optionSelectedBg: '#f4f4f5', optionActiveBg: '#fafafa', optionSelectedFontWeight: 500,
        borderRadius: 6,
      },
      Alert: {
        borderRadiusLG: 8,
      },
      Modal: {
        borderRadiusLG: 12,
      },
      Progress: {
        circleTextColor: '#262626', defaultColor: '#18181b', remainingColor: '#f4f4f5',
      },
      Steps: {
        iconSize: 32,
      },
      Switch: {
        trackHeight: 22, trackMinWidth: 44, innerMinMargin: 4, innerMaxMargin: 24,
      },
      Checkbox: {
        borderRadiusSM: 4,
      },
      Slider: {
        trackBg: '#f4f4f5', trackHoverBg: '#e4e4e7', handleSize: 18, handleSizeHover: 20,
        railSize: 6,
      },
      ColorPicker: {
        borderRadius: 6,
      },
      Notification: {
        colorSuccessBg: '#f0fdf4', colorErrorBg: '#fef2f2', colorInfoBg: '#f5f5f5',
        colorWarningBg: '#fff7ed',
      },
      Layout: {
        bodyBg: '#fafafa', footerBg: '#fafafa', headerBg: '#ffffff', headerColor: '#18181b',
        siderBg: '#ffffff', triggerBg: '#f4f4f5', triggerColor: '#18181b',
      },
      Menu: {
        activeBarBorderWidth: 0, itemBg: 'transparent', subMenuItemBg: 'transparent',
      },
    },
  },
  // 中性描边 · shadcn · 主色 #262626 · 圆角 10 · LIGHT
  'lobe': {
    algorithm: antdTheme.defaultAlgorithm,
    token: {
      colorPrimaryBg: '#f5f5f5', colorPrimaryBgHover: '#eeeeee', colorPrimaryBorder: '#aaaaaa',
      colorPrimaryBorderHover: '#cccccc', colorPrimaryHover: '#333333', colorPrimary: '#222222',
      colorPrimaryActive: '#111111', colorPrimaryTextHover: '#333333',
      colorPrimaryText: '#222222', colorPrimaryTextActive: '#111111', colorSuccess: '#379d4a',
      colorWarning: '#ee9e0b', colorError: '#ec5e41', colorInfo: '#0072f5',
      colorTextBase: '#080808', colorBgBase: '#ffffff', colorLink: '#0072f5',
      colorLinkHover: '#4c90ff', colorLinkActive: '#005ae0', colorTextLightSolid: '#f8f8f8',
      colorSuccessBg: '#f4fdeb', colorSuccessBgHover: '#e7f8dd', colorSuccessBorder: '#c7eabd',
      colorSuccessBorderHover: '#d8f2ce', colorSuccessHover: '#71c179',
      colorSuccessActive: '#007944', colorSuccessText: '#379d4a',
      colorSuccessTextHover: '#71c179', colorSuccessTextActive: '#007944',
      colorWarningBg: '#fffdff', colorWarningBgHover: '#fff9f7', colorWarningBorder: '#ffeedc',
      colorWarningBorderHover: '#fff4eb', colorWarningHover: '#ffc368',
      colorWarningActive: '#d59300', colorWarningText: '#ee9e0b',
      colorWarningTextHover: '#ffc368', colorWarningTextActive: '#d59300',
      colorErrorBg: '#fff7f6', colorErrorBgHover: '#ffece9', colorErrorBorder: '#ffcec5',
      colorErrorBorderHover: '#ffded9', colorErrorHover: '#fb745a', colorErrorActive: '#a53716',
      colorErrorText: '#ec5e41', colorErrorTextHover: '#fb745a', colorErrorTextActive: '#a53716',
      colorInfoBg: '#fcfbff', colorInfoBgHover: '#f1f5ff', colorInfoBorder: '#cedfff',
      colorInfoBorderHover: '#e2ebff', colorInfoHover: '#4c90ff', colorInfoActive: '#005ae0',
      colorInfoText: '#0072f5', colorInfoTextHover: '#4c90ff', colorInfoTextActive: '#005ae0',
      colorText: '#080808', colorTextSecondary: '#666666', colorTextTertiary: '#999999',
      colorTextQuaternary: '#bbbbbb', colorTextDisabled: '#bbbbbb', colorBgContainer: '#ffffff',
      colorBgElevated: '#ffffff', colorBgLayout: '#f8f8f8', colorBgSpotlight: '#dddddd',
      colorBgMask: 'rgba(0, 0, 0, 0.44)', colorBorder: '#e3e3e3',
      colorBorderSecondary: '#eeeeee', colorSplit: '#eeeeee', colorFill: 'rgba(0, 0, 0, 0.12)',
      colorFillSecondary: 'rgba(0, 0, 0, 0.06)', colorFillTertiary: 'rgba(0, 0, 0, 0.03)',
      colorFillQuaternary: 'rgba(0, 0, 0, 0.015)', controlOutline: 'rgba(0, 0, 0, 0.12)',
      fontSize: 14, fontSizeSM: 12,
      fontFamily: '"HarmonyOS Sans","Segoe UI","SF Pro Display",-apple-system,BlinkMacSystemFont,Roboto,Oxygen,Ubuntu,Cantarell,"Open Sans","Helvetica Neue",sans-serif,"HarmonyOS Sans SC","PingFang SC","Hiragino Sans GB","Microsoft Yahei UI","Microsoft Yahei","Source Han Sans CN",sans-serif,"Segoe UI Emoji","Segoe UI Symbol","Apple Color Emoji","Twemoji Mozilla","Noto Color Emoji","Android Emoji"',
      fontFamilyCode: 'Hack,ui-monospace,SFMono-Regular,SF Mono,Menlo,Consolas,"HarmonyOS Sans SC","PingFang SC","Hiragino Sans GB","Microsoft Yahei UI","Microsoft Yahei","Source Han Sans CN",sans-serif,"Segoe UI Emoji","Segoe UI Symbol","Apple Color Emoji","Twemoji Mozilla","Noto Color Emoji","Android Emoji"',
      lineHeight: 1.5714, borderRadius: 8, borderRadiusXS: 4, borderRadiusSM: 6,
      borderRadiusLG: 12, controlHeight: 36, controlHeightSM: 28, controlHeightLG: 40,
      boxShadow: '0 40px 80px rgba(0, 0, 0, 0.06), 0 20px 40px rgba(0, 0, 0, 0.05), 0 10px 20px rgba(0, 0, 0, 0.04), 0 5px 10px rgba(0, 0, 0, 0.03), 0 2px 4px rgba(0, 0, 0, 0.02)',
      boxShadowSecondary: '0 17.5px 23.4px rgba(0, 0, 0, 0.04), 0 9.4px 12.5px rgba(0, 0, 0, 0.03), 0 5.25px 7px rgba(0, 0, 0, 0.02), 0 2.8px 3.7px -2px rgba(0, 0, 0, 0.01), 0 1.2px 1.5px rgba(0, 0, 0, 0.01)',
      boxShadowTertiary: '0 1px 2px rgba(0, 0, 0, 0.04), 0 2px 4px rgba(0, 0, 0, 0.02)',
    },
    components: {
      Button: {
        primaryShadow: 'none', defaultShadow: 'none', dangerShadow: 'none',
        contentFontSizeSM: 12, defaultBorderColor: '#e3e3e3', defaultColor: '#080808',
        defaultBg: '#ffffff', defaultHoverBg: 'rgba(0, 0, 0, 0.03)',
        defaultHoverBorderColor: '#e3e3e3', defaultHoverColor: '#080808',
        defaultActiveBg: 'rgba(0, 0, 0, 0.06)', defaultActiveBorderColor: '#e3e3e3',
        borderRadius: 8, fontWeight: 500,
      },
      Input: {
        activeShadow: 'none', hoverBorderColor: '#e3e3e3', activeBorderColor: '#e3e3e3',
        borderRadius: 6,
      },
      InputNumber: {
        activeShadow: 'none', hoverBorderColor: '#e3e3e3', activeBorderColor: '#e3e3e3',
      },
      Mentions: {
        hoverBorderColor: '#e3e3e3', activeBorderColor: '#e3e3e3',
      },
      Select: {
        activeBorderColor: '#e3e3e3', hoverBorderColor: '#e3e3e3', optionSelectedBg: '#f8f8f8',
        optionActiveBg: 'rgba(0, 0, 0, 0.03)', optionSelectedFontWeight: 500, borderRadius: 6,
      },
      DatePicker: {
        activeBorderColor: '#e3e3e3', hoverBorderColor: '#e3e3e3',
      },
      Alert: {
        borderRadiusLG: 8,
      },
      Modal: {
        borderRadiusLG: 12,
      },
      Card: {
        borderRadiusLG: 12,
      },
      Progress: {
        circleTextColor: '#080808', defaultColor: '#222222',
        remainingColor: 'rgba(0, 0, 0, 0.06)',
      },
      Switch: {
        trackHeight: 22, trackMinWidth: 44,
      },
      Checkbox: {
        borderRadiusSM: 4,
      },
      Layout: {
        bodyBg: '#f8f8f8', footerBg: '#f8f8f8', headerBg: '#ffffff', headerColor: '#080808',
        siderBg: '#ffffff', triggerBg: '#f8f8f8', triggerColor: '#080808',
      },
      Menu: {
        activeBarBorderWidth: 0, itemBg: 'transparent', subMenuItemBg: 'transparent',
        itemColor: '#666666', itemHoverColor: '#080808', itemSelectedColor: '#080808',
        itemHoverBg: 'rgba(0, 0, 0, 0.03)', itemSelectedBg: 'rgba(0, 0, 0, 0.06)',
      },
      Notification: {
        colorSuccessBg: '#f4fdeb', colorErrorBg: '#fff7f6', colorInfoBg: '#fcfbff',
        colorWarningBg: '#fff9f7',
      },
    },
  },
  // 递进投影 · lobe · 主色 #222222 · 圆角 8 · LIGHT
  'mui': {
    algorithm: antdTheme.defaultAlgorithm,
    token: {
      colorPrimary: '#1976d2', colorSuccess: '#2e7d32', colorWarning: '#ed6c02',
      colorError: '#d32f2f', colorInfo: '#0288d1', colorLink: '#1976d2',
      colorLinkHover: '#42a5f5', colorLinkActive: '#1565c0', colorTextBase: '#000',
      colorBgBase: '#fff', colorText: 'rgba(0, 0, 0, 0.87)',
      colorTextSecondary: 'rgba(0, 0, 0, 0.6)', colorTextTertiary: 'rgba(0, 0, 0, 0.38)',
      colorTextQuaternary: 'rgba(0, 0, 0, 0.26)', colorTextDisabled: 'rgba(0, 0, 0, 0.38)',
      colorTextPlaceholder: 'rgba(0, 0, 0, 0.38)', colorTextHeading: 'rgba(0, 0, 0, 0.87)',
      colorTextLabel: 'rgba(0, 0, 0, 0.6)', colorTextDescription: 'rgba(0, 0, 0, 0.6)',
      colorTextLightSolid: '#fff', colorIcon: 'rgba(0, 0, 0, 0.54)',
      colorIconHover: 'rgba(0, 0, 0, 0.87)', colorBgContainer: '#fff', colorBgElevated: '#fff',
      colorBgLayout: '#fff', colorBgSpotlight: 'rgba(97, 97, 97, 0.92)',
      colorBgMask: 'rgba(0, 0, 0, 0.5)', colorBgContainerDisabled: 'rgba(0, 0, 0, 0.12)',
      colorBgTextHover: 'rgba(0, 0, 0, 0.04)', colorBgTextActive: 'rgba(0, 0, 0, 0.08)',
      colorBorder: 'rgba(0, 0, 0, 0.12)', colorBorderSecondary: 'rgba(0, 0, 0, 0.12)',
      colorSplit: 'rgba(0, 0, 0, 0.12)', colorFill: 'rgba(0, 0, 0, 0.12)',
      colorFillSecondary: 'rgba(0, 0, 0, 0.08)', colorFillTertiary: 'rgba(0, 0, 0, 0.04)',
      colorFillQuaternary: '#f5f5f5', colorFillContent: 'rgba(0, 0, 0, 0.04)',
      colorFillContentHover: 'rgba(0, 0, 0, 0.08)', colorFillAlter: '#f5f5f5',
      colorHighlight: '#d32f2f', colorPrimaryBg: '#e3f2fd', colorPrimaryBgHover: '#bbdefb',
      colorPrimaryBorder: '#90caf9', colorPrimaryBorderHover: '#64b5f6',
      colorPrimaryHover: '#42a5f5', colorPrimaryActive: '#1565c0', colorPrimaryText: '#1976d2',
      colorPrimaryTextHover: '#42a5f5', colorPrimaryTextActive: '#1565c0',
      colorSuccessBg: '#e8f5e9', colorSuccessBgHover: '#c8e6c9', colorSuccessBorder: '#a5d6a7',
      colorSuccessBorderHover: '#81c784', colorSuccessHover: '#4caf50',
      colorSuccessActive: '#1b5e20', colorSuccessText: '#2e7d32',
      colorSuccessTextHover: '#4caf50', colorSuccessTextActive: '#1b5e20',
      colorWarningBg: '#fff3e0', colorWarningBgHover: '#ffe0b2', colorWarningBorder: '#ffcc80',
      colorWarningBorderHover: '#ffb74d', colorWarningHover: '#ff9800',
      colorWarningActive: '#e65100', colorWarningText: '#ed6c02',
      colorWarningTextHover: '#ff9800', colorWarningTextActive: '#e65100',
      colorErrorBg: '#ffebee', colorErrorBgHover: '#ffcdd2', colorErrorBorder: '#ef9a9a',
      colorErrorBorderHover: '#e57373', colorErrorHover: '#ef5350', colorErrorActive: '#c62828',
      colorErrorText: '#d32f2f', colorErrorTextHover: '#ef5350', colorErrorTextActive: '#c62828',
      colorInfoBg: '#e1f5fe', colorInfoBgHover: '#b3e5fc', colorInfoBorder: '#81d4fa',
      colorInfoBorderHover: '#4fc3f7', colorInfoHover: '#03a9f4', colorInfoActive: '#01579b',
      colorInfoText: '#0288d1', colorInfoTextHover: '#03a9f4', colorInfoTextActive: '#01579b',
      controlHeight: 32, controlHeightSM: 24, controlHeightLG: 40, controlPaddingHorizontal: 14,
      controlPaddingHorizontalSM: 8, controlItemBgHover: 'rgba(0, 0, 0, 0.04)',
      controlItemBgActive: 'rgba(25, 118, 210, 0.08)',
      controlItemBgActiveHover: 'rgba(25, 118, 210, 0.12)',
      controlOutline: 'rgba(25, 118, 210, 0.12)', controlOutlineWidth: 2,
      colorErrorOutline: 'rgba(211, 47, 47, 0.12)',
      colorWarningOutline: 'rgba(237, 108, 2, 0.12)',
      fontFamily: '"Roboto", "Helvetica", "Arial", sans-serif',
      fontFamilyCode: 'Consolas, "Liberation Mono", Menlo, Courier, monospace', fontSize: 14,
      fontSizeSM: 12, fontSizeLG: 16, fontSizeXL: 20, lineHeight: 1.43, lineHeightSM: 1.66,
      lineHeightLG: 1.5, fontWeightStrong: 500, lineWidth: 1, lineType: 'solid', borderRadius: 4,
      borderRadiusXS: 1, borderRadiusSM: 2, borderRadiusLG: 4, borderRadiusOuter: 4, sizeUnit: 4,
      sizeStep: 4, sizePopupArrow: 8, paddingXXS: 4, paddingXS: 8, paddingSM: 12, padding: 16,
      paddingMD: 16, paddingLG: 24, paddingXL: 32, paddingContentHorizontal: 16,
      paddingContentHorizontalLG: 24, paddingContentVertical: 8, paddingContentVerticalLG: 12,
      marginXXS: 4, marginXS: 8, marginSM: 12, margin: 16, marginMD: 16, marginLG: 24,
      marginXL: 32,
      boxShadow: '0px 2px 1px -1px rgba(0,0,0,0.2),0px 1px 1px 0px rgba(0,0,0,0.14),0px 1px 3px 0px rgba(0,0,0,0.12)',
      boxShadowSecondary: '0px 5px 5px -3px rgba(0,0,0,0.2),0px 8px 10px 1px rgba(0,0,0,0.14),0px 3px 14px 2px rgba(0,0,0,0.12)',
      boxShadowTertiary: '0px 2px 1px -1px rgba(0,0,0,0.2),0px 1px 1px 0px rgba(0,0,0,0.14),0px 1px 3px 0px rgba(0,0,0,0.12)',
      dropShadowPopover: 'none', motionEaseInOut: 'cubic-bezier(0.4, 0, 0.2, 1)',
      // 不设 motionEaseIn：antd 6.7.5 全库无此 token 的消费点，写了不会生效
      motionEaseOut: 'cubic-bezier(0.0, 0, 0.2, 1)',
      motionDurationFast: '150ms', motionDurationMid: '200ms', motionDurationSlow: '300ms',
      zIndexBase: 0, zIndexPopupBase: 1300,
    },
    components: {
      Alert: {
        defaultPadding: '6px 16px', withDescriptionPadding: '16px', borderRadiusLG: 4,
      },
      Anchor: {
        colorPrimary: '#1976d2', colorText: 'rgba(0, 0, 0, 0.6)',
      },
      Avatar: {
        containerSize: 40, containerSizeLG: 56, containerSizeSM: 32, textFontSize: 20,
        textFontSizeLG: 24, textFontSizeSM: 14,
      },
      Badge: {
        indicatorHeight: 20, indicatorHeightSM: 14, dotSize: 8, textFontSize: 12,
        textFontSizeSM: 10, colorBgContainer: '#d32f2f', colorError: '#d32f2f',
        colorSuccess: '#2e7d32', colorWarning: '#ed6c02', colorInfo: '#1976d2',
      },
      Breadcrumb: {
        itemColor: 'rgba(0, 0, 0, 0.6)', lastItemColor: 'rgba(0, 0, 0, 0.87)',
        linkColor: 'rgba(0, 0, 0, 0.6)', linkHoverColor: 'rgba(0, 0, 0, 0.87)',
        separatorColor: 'rgba(0, 0, 0, 0.38)',
      },
      Button: {
        controlHeight: 36, controlHeightSM: 30, controlHeightLG: 40, fontWeight: 500, iconGap: 8,
        primaryColor: '#fff',
        primaryShadow: '0px 3px 1px -2px rgba(0,0,0,0.2), 0px 2px 2px 0px rgba(0,0,0,0.14), 0px 1px 5px 0px rgba(0,0,0,0.12)',
        defaultShadow: 'none', dangerColor: '#fff',
        dangerShadow: '0px 3px 1px -2px rgba(0,0,0,0.2), 0px 2px 2px 0px rgba(0,0,0,0.14), 0px 1px 5px 0px rgba(0,0,0,0.12)',
        textTextColor: '#1976d2', textTextHoverColor: '#1976d2', textTextActiveColor: '#1565c0',
        textHoverBg: 'rgba(25, 118, 210, 0.04)', linkHoverBg: 'rgba(25, 118, 210, 0.04)',
        paddingInline: 16, paddingInlineSM: 10, paddingInlineLG: 22, paddingBlock: 6,
        paddingBlockSM: 4, paddingBlockLG: 7, contentFontSize: 14, contentFontSizeSM: 13,
        contentFontSizeLG: 15, contentLineHeight: 1.75, contentLineHeightSM: 1.75,
        contentLineHeightLG: 1.75, onlyIconSize: 18, onlyIconSizeSM: 18, onlyIconSizeLG: 22,
        borderRadius: 4, borderRadiusSM: 4, borderRadiusLG: 4,
      },
      Calendar: {
        fullBg: '#fff', fullPanelBg: '#fff', itemActiveBg: 'rgba(25, 118, 210, 0.08)',
        colorPrimary: '#1976d2',
      },
      Card: {
        headerBg: '#fff', headerFontSize: 16, headerFontSizeSM: 14, headerHeight: 48,
        headerHeightSM: 40, headerPadding: 16, headerPaddingSM: 12, bodyPadding: 16,
        bodyPaddingSM: 12, actionsBg: '#fff', extraColor: 'rgba(0, 0, 0, 0.6)',
        borderRadiusLG: 4,
        // 海拔 1 的投影。给静息态这个键即可，无需行内 !important 覆盖
        boxShadowTertiary: '0px 2px 1px -1px rgba(0,0,0,0.2),0px 1px 1px 0px rgba(0,0,0,0.14),0px 1px 3px 0px rgba(0,0,0,0.12)',
      },
      Cascader: {
        optionSelectedBg: 'rgba(25, 118, 210, 0.08)', optionSelectedColor: 'rgba(0, 0, 0, 0.87)',
        optionSelectedFontWeight: 400, optionPadding: '6px 16px', optionFontSize: 14,
        optionLineHeight: 1.5, optionHeight: 36, controlItemBgHover: 'rgba(0, 0, 0, 0.04)',
      },
      Checkbox: {
        colorPrimary: '#1976d2', colorPrimaryHover: '#1976d2',
        colorBorder: 'rgba(0, 0, 0, 0.54)', borderRadiusSM: 2,
      },
      Collapse: {
        headerBg: '#fff', contentBg: '#fff', headerPadding: '12px 16px', contentPadding: '16px',
        borderRadiusLG: 4,
      },
      ColorPicker: {
        colorBgElevated: '#fff', colorBorder: 'rgba(0, 0, 0, 0.23)',
        colorPrimaryHover: 'rgba(0, 0, 0, 0.87)', controlOutline: 'transparent',
        controlOutlineWidth: 0, borderRadius: 4, controlHeight: 36, controlHeightSM: 36,
        controlHeightLG: 40, fontSize: 14, fontSizeSM: 14, lineHeightSM: 1.43,
        boxShadowSecondary: 'none',
      },
      DatePicker: {
        activeBorderColor: '#1976d2', hoverBorderColor: 'rgba(0, 0, 0, 0.87)',
        activeShadow: 'none', cellActiveWithRangeBg: 'rgba(25, 118, 210, 0.08)',
        cellHoverWithRangeBg: 'rgba(25, 118, 210, 0.04)', addonBg: '#fff', borderRadius: 4,
        controlHeight: 36, controlHeightSM: 36, controlHeightLG: 40,
        colorBorder: 'rgba(0, 0, 0, 0.23)', inputFontSize: 14, inputFontSizeLG: 16,
        inputFontSizeSM: 14,
        boxShadowSecondary: '0px 5px 5px -3px rgba(0,0,0,0.2),0px 8px 10px 1px rgba(0,0,0,0.14),0px 3px 14px 2px rgba(0,0,0,0.12)',
      },
      Descriptions: {
        labelBg: '#f5f5f5', titleMarginBottom: 16, itemPaddingBottom: 12,
      },
      Divider: {
        colorSplit: 'rgba(0, 0, 0, 0.12)', textPaddingInline: 16,
      },
      Drawer: {
        zIndexPopup: 1200, colorBgElevated: '#fff',
        boxShadowDrawerLeft: '0px 5px 5px -3px rgba(0,0,0,0.2),0px 8px 10px 1px rgba(0,0,0,0.14),0px 3px 14px 2px rgba(0,0,0,0.12)',
        boxShadowDrawerRight: '0px 5px 5px -3px rgba(0,0,0,0.2),0px 8px 10px 1px rgba(0,0,0,0.14),0px 3px 14px 2px rgba(0,0,0,0.12)',
        boxShadowDrawerUp: '0px 5px 5px -3px rgba(0,0,0,0.2),0px 8px 10px 1px rgba(0,0,0,0.14),0px 3px 14px 2px rgba(0,0,0,0.12)',
        boxShadowDrawerDown: '0px 5px 5px -3px rgba(0,0,0,0.2),0px 8px 10px 1px rgba(0,0,0,0.14),0px 3px 14px 2px rgba(0,0,0,0.12)',
        footerPaddingBlock: 8, footerPaddingInline: 16,
      },
      Dropdown: {
        controlItemBgHover: 'rgba(0, 0, 0, 0.04)',
        controlItemBgActive: 'rgba(25, 118, 210, 0.08)', paddingBlock: 8, borderRadiusLG: 4,
        boxShadowSecondary: '0px 5px 5px -3px rgba(0,0,0,0.2),0px 8px 10px 1px rgba(0,0,0,0.14),0px 3px 14px 2px rgba(0,0,0,0.12)',
        zIndexPopup: 1500,
      },
      Empty: {
        colorTextDescription: 'rgba(0, 0, 0, 0.6)',
      },
      FloatButton: {
        colorBgElevated: '#1976d2', colorTextLightSolid: '#fff', borderRadiusLG: 28,
      },
      Form: {
        labelColor: 'rgba(0, 0, 0, 0.6)', labelFontSize: 14, itemMarginBottom: 24,
        verticalLabelPadding: '0 0 8px',
      },
      Image: {
        previewOperationColor: '#fff', previewOperationColorDisabled: 'rgba(255, 255, 255, 0.5)',
        zIndexPopup: 1300,
      },
      Input: {
        controlHeight: 36, controlHeightSM: 36, controlHeightLG: 40, activeShadow: 'none',
        hoverBorderColor: 'rgba(0, 0, 0, 0.87)', activeBorderColor: '#1976d2',
        errorActiveShadow: 'none', warningActiveShadow: 'none', paddingInline: 14,
        paddingInlineSM: 10, paddingInlineLG: 14, paddingBlock: 5, paddingBlockSM: 3,
        paddingBlockLG: 8, addonBg: '#f5f5f5', inputFontSize: 14, inputFontSizeLG: 16,
        inputFontSizeSM: 14, borderRadius: 4,
      },
      InputNumber: {
        controlHeight: 36, controlHeightSM: 36, controlHeightLG: 40, activeShadow: 'none',
        hoverBorderColor: 'rgba(0, 0, 0, 0.87)', activeBorderColor: '#1976d2',
        errorActiveShadow: 'none', warningActiveShadow: 'none', inputFontSize: 14,
        inputFontSizeLG: 16, inputFontSizeSM: 14, paddingInline: 14, paddingInlineSM: 10,
        paddingInlineLG: 14, paddingBlock: 5, paddingBlockSM: 3, paddingBlockLG: 8,
        addonBg: '#f5f5f5', handleHoverColor: '#1976d2', handleActiveBg: 'rgba(0, 0, 0, 0.08)',
        borderRadius: 4,
      },
      Layout: {
        bodyBg: '#fff', footerBg: '#fff', headerBg: '#fff', headerHeight: 64,
        headerPadding: '0 24px', headerColor: 'rgba(0, 0, 0, 0.87)', siderBg: '#fff',
        triggerBg: '#f5f5f5', triggerColor: 'rgba(0, 0, 0, 0.87)', lightSiderBg: '#fff',
        lightTriggerBg: '#f5f5f5', lightTriggerColor: 'rgba(0, 0, 0, 0.87)',
      },
      List: {
        itemPadding: '8px 16px', itemPaddingSM: '6px 16px', itemPaddingLG: '12px 24px',
      },
      // antd 6 起 List 被 Listy 取代，行内边距要同步到 Listy 才不丢
      Listy: {
        itemPaddingBlock: 8, itemPaddingInline: 16,
      },
      Mentions: {
        activeShadow: 'none', hoverBorderColor: 'rgba(0, 0, 0, 0.87)',
        activeBorderColor: '#1976d2', errorActiveShadow: 'none', warningActiveShadow: 'none',
        paddingInline: 14, paddingBlock: 5, borderRadius: 4,
      },
      Menu: {
        fontSize: 14, activeBarBorderWidth: 0, activeBarHeight: 0, activeBarWidth: 0,
        itemBg: 'transparent', itemColor: 'rgba(0, 0, 0, 0.87)',
        itemHoverBg: 'rgba(0, 0, 0, 0.04)', itemHoverColor: 'rgba(0, 0, 0, 0.87)',
        itemActiveBg: 'rgba(0, 0, 0, 0.08)', itemSelectedBg: 'rgba(25, 118, 210, 0.08)',
        itemSelectedColor: '#1976d2', itemDisabledColor: 'rgba(0, 0, 0, 0.38)',
        subMenuItemBg: 'transparent', subMenuItemSelectedColor: '#1976d2', itemBorderRadius: 0,
        subMenuItemBorderRadius: 0, itemHeight: 40, itemMarginBlock: 0, itemMarginInline: 0,
        itemPaddingInline: 16, iconSize: 18, iconMarginInlineEnd: 12,
        groupTitleColor: 'rgba(0, 0, 0, 0.6)', groupTitleFontSize: 14, darkItemBg: '#212121',
        darkItemColor: 'rgba(255, 255, 255, 0.7)', darkItemHoverBg: 'rgba(255, 255, 255, 0.08)',
        darkItemHoverColor: '#fff', darkItemSelectedBg: 'rgba(25, 118, 210, 0.24)',
        darkItemSelectedColor: '#fff', darkSubMenuItemBg: 'transparent',
      },
      Message: {
        zIndexPopup: 1400, contentBg: '#212121', contentPadding: '6px 16px', borderRadiusLG: 4,
        boxShadow: '0px 2px 1px -1px rgba(0,0,0,0.2),0px 1px 1px 0px rgba(0,0,0,0.14),0px 1px 3px 0px rgba(0,0,0,0.12)',
        boxShadowTertiary: '0px 2px 1px -1px rgba(0,0,0,0.2),0px 1px 1px 0px rgba(0,0,0,0.14),0px 1px 3px 0px rgba(0,0,0,0.12)',
      },
      Modal: {
        titleColor: 'rgba(0, 0, 0, 0.87)', titleFontSize: 20, titleLineHeight: 1.6,
        borderRadiusLG: 4,
        boxShadow: '0px 2px 1px -1px rgba(0,0,0,0.2),0px 1px 1px 0px rgba(0,0,0,0.14),0px 1px 3px 0px rgba(0,0,0,0.12)',
      },
      Notification: {
        width: 384, colorSuccessBg: 'rgb(237, 247, 237)', colorErrorBg: 'rgb(253, 237, 237)',
        colorInfoBg: 'rgb(229, 246, 253)', colorWarningBg: 'rgb(255, 244, 229)',
        progressBg: '#1976d2', zIndexPopup: 1400, borderRadiusLG: 4,
        boxShadow: '0px 2px 1px -1px rgba(0,0,0,0.2),0px 1px 1px 0px rgba(0,0,0,0.14),0px 1px 3px 0px rgba(0,0,0,0.12)',
      },
      Pagination: {
        itemActiveBg: '#1976d2', itemActiveColor: '#fff', itemBg: 'transparent',
        itemInputBg: '#fff', itemLinkBg: 'transparent', itemSize: 32, itemSizeSM: 26,
        borderRadius: 16,
      },
      Popconfirm: {
        colorBgElevated: '#fff',
        boxShadowSecondary: '0px 2px 1px -1px rgba(0,0,0,0.2),0px 1px 1px 0px rgba(0,0,0,0.14),0px 1px 3px 0px rgba(0,0,0,0.12)',
        borderRadiusLG: 4, zIndexPopup: 1500,
      },
      Popover: {
        titleMinWidth: 0, colorBgElevated: '#fff',
        dropShadowPopover: 'drop-shadow(0px 2px 1px rgba(0,0,0,0.2)) drop-shadow(0px 1px 1px rgba(0,0,0,0.14)) drop-shadow(0px 1px 3px rgba(0,0,0,0.12))',
        innerPadding: 16, titleMarginBottom: 8, titlePadding: 0, innerContentPadding: 0,
        boxShadowSecondary: '0px 2px 1px -1px rgba(0,0,0,0.2),0px 1px 1px 0px rgba(0,0,0,0.14),0px 1px 3px 0px rgba(0,0,0,0.12)',
        borderRadiusLG: 4, zIndexPopup: 1500,
      },
      Progress: {
        circleTextColor: 'rgba(0, 0, 0, 0.87)', defaultColor: '#1976d2',
        remainingColor: '#a7caed', lineBorderRadius: 0,
      },
      QRCode: {
        colorText: 'rgba(0, 0, 0, 0.87)', colorBorder: 'rgba(0, 0, 0, 0.12)',
      },
      Radio: {
        buttonBg: '#fff', buttonCheckedBg: '#fff', buttonColor: 'rgba(0, 0, 0, 0.87)',
        buttonCheckedBgDisabled: 'rgba(0, 0, 0, 0.12)',
        buttonCheckedColorDisabled: 'rgba(0, 0, 0, 0.38)', colorPrimary: '#1976d2',
        colorPrimaryHover: '#1976d2', colorBorder: 'rgba(0, 0, 0, 0.54)', dotSize: 10,
        radioSize: 20, wrapperMarginInlineEnd: 16,
      },
      Rate: {
        starColor: '#faaf00', starBg: 'rgba(0, 0, 0, 0.12)', starSize: 20,
      },
      Result: {
        titleFontSize: 24, subtitleFontSize: 14, iconFontSize: 72,
      },
      Segmented: {
        itemColor: 'rgba(0, 0, 0, 0.54)', itemHoverColor: 'rgba(0, 0, 0, 0.87)',
        itemHoverBg: 'rgba(0, 0, 0, 0.04)', itemActiveBg: 'rgba(0, 0, 0, 0.08)',
        itemSelectedBg: 'rgba(0, 0, 0, 0.08)', itemSelectedColor: 'rgba(0, 0, 0, 0.87)',
        trackBg: 'rgba(0, 0, 0, 0.04)', trackPadding: 4, borderRadius: 20, borderRadiusSM: 16,
      },
      Select: {
        controlHeight: 36, controlHeightSM: 36, controlHeightLG: 40, fontSize: 14,
        colorBorder: 'rgba(0, 0, 0, 0.23)', activeBorderColor: '#1976d2',
        activeOutlineColor: 'transparent', hoverBorderColor: 'rgba(0, 0, 0, 0.87)',
        fontSizeSM: 14, optionSelectedColor: 'rgba(0, 0, 0, 0.87)',
        optionSelectedFontWeight: 400, optionSelectedBg: 'rgba(25, 118, 210, 0.08)',
        optionActiveBg: 'rgba(0, 0, 0, 0.04)', optionPadding: '6px 16px', optionFontSize: 14,
        optionLineHeight: 1.5, optionHeight: 34, selectorBg: '#fff', clearBg: '#fff',
        multipleItemBg: '#eeeeee', multipleItemBorderColor: 'transparent',
        multipleItemHeight: 24, multipleItemHeightLG: 28, multipleItemHeightSM: 20,
        zIndexPopup: 1500, borderRadius: 4,
      },
      Skeleton: {
        gradientFromColor: '#f5f5f5', gradientToColor: '#eeeeee',
      },
      Slider: {
        railSize: 4, handleSize: 20, handleSizeHover: 20, handleLineWidth: 0,
        handleLineWidthHover: 0, dotSize: 0, railBg: 'rgba(25, 118, 210, 0.12)',
        railHoverBg: 'rgba(25, 118, 210, 0.16)', trackBg: '#1976d2', trackHoverBg: '#1976d2',
        handleColor: '#1976d2', handleActiveColor: '#1976d2',
        handleActiveOutlineColor: 'rgba(25, 118, 210, 0.12)', dotBorderColor: 'transparent',
        dotActiveBorderColor: 'transparent', trackBgDisabled: 'rgba(0, 0, 0, 0.12)',
        handleColorDisabled: 'rgba(0, 0, 0, 0.26)', controlSize: 30,
      },
      Spin: {
        colorPrimary: '#1976d2', dotSize: 24, dotSizeLG: 32, dotSizeSM: 16,
      },
      Statistic: {
        titleFontSize: 14, contentFontSize: 28, colorTextDescription: 'rgba(0, 0, 0, 0.6)',
      },
      Steps: {
        iconSize: 24, iconSizeSM: 20, iconTop: 0, titleLineHeight: 1.5, customIconSize: 24,
        customIconTop: 0, navArrowColor: 'rgba(0, 0, 0, 0.38)', colorPrimary: '#1976d2',
        colorText: 'rgba(0, 0, 0, 0.87)', colorTextDescription: 'rgba(0, 0, 0, 0.6)',
        colorTextDisabled: 'rgba(0, 0, 0, 0.38)',
      },
      Switch: {
        trackHeight: 22, trackHeightSM: 18, trackMinWidth: 42, trackMinWidthSM: 32,
        trackPadding: 2, handleBg: '#fff', handleSize: 18, handleSizeSM: 14, innerMinMargin: 6,
        innerMaxMargin: 22, innerMinMarginSM: 4, innerMaxMarginSM: 18, colorPrimary: '#1976d2',
        colorTextQuaternary: 'rgba(0, 0, 0, 0.38)',
      },
      Table: {
        headerBg: '#fff', headerColor: 'rgba(0, 0, 0, 0.87)',
        headerSortActiveBg: 'rgba(0, 0, 0, 0.08)', headerSortHoverBg: 'rgba(0, 0, 0, 0.04)',
        bodySortBg: 'rgba(0, 0, 0, 0.04)', rowHoverBg: 'rgba(0, 0, 0, 0.04)',
        rowSelectedBg: 'rgba(25, 118, 210, 0.08)',
        rowSelectedHoverBg: 'rgba(25, 118, 210, 0.12)', rowExpandedBg: '#fafafa',
        cellPaddingBlock: 12, cellPaddingInline: 16, cellPaddingBlockMD: 10,
        cellPaddingInlineMD: 16, cellPaddingBlockSM: 8, cellPaddingInlineSM: 16,
        cellFontSize: 14, cellFontSizeMD: 14, cellFontSizeSM: 13,
        borderColor: 'rgba(0, 0, 0, 0.12)', headerBorderRadius: 0,
        headerSplitColor: 'rgba(0, 0, 0, 0.12)', footerBg: '#fff',
        footerColor: 'rgba(0, 0, 0, 0.6)', filterDropdownBg: '#fff',
        filterDropdownMenuBg: '#fff', stickyScrollBarBg: 'rgba(0, 0, 0, 0.12)',
        stickyScrollBarBorderRadius: 4,
      },
      Tabs: {
        horizontalItemGutter: 32, horizontalItemPadding: '12px 0',
        horizontalItemPaddingSM: '8px 0', horizontalItemPaddingLG: '16px 0', titleFontSize: 14,
        titleFontSizeLG: 14, titleFontSizeSM: 14, inkBarColor: '#1976d2',
        itemColor: 'rgba(0, 0, 0, 0.6)', itemHoverColor: '#1976d2', itemSelectedColor: '#1976d2',
        itemActiveColor: '#1565c0',
      },
      Tag: {
        defaultBg: '#f5f5f5', defaultColor: 'rgba(0, 0, 0, 0.87)', solidTextColor: '#fff',
        borderRadiusSM: 11,
      },
      Timeline: {
        dotBg: '#fff', dotBorderWidth: 2, tailColor: 'rgba(0, 0, 0, 0.12)',
        colorPrimary: '#1976d2',
      },
      Tooltip: {
        colorBgSpotlight: 'rgba(97, 97, 97, 0.92)', colorTextLightSolid: '#fff', borderRadius: 4,
        fontSize: 11, paddingXS: 4, paddingSM: 8, boxShadowSecondary: 'none', zIndexPopup: 1500,
      },
      Tour: {
        colorBgElevated: '#fff', borderRadiusLG: 4, zIndexPopup: 1500,
      },
      Transfer: {
        headerHeight: 48, itemHeight: 40, listHeight: 200, listWidth: 180,
        colorBgContainer: '#fff', colorBorder: 'rgba(0, 0, 0, 0.12)',
      },
      Tree: {
        nodeHoverBg: 'rgba(0, 0, 0, 0.04)', nodeSelectedBg: 'rgba(25, 118, 210, 0.08)',
        titleHeight: 32, indentSize: 24,
      },
      TreeSelect: {
        nodeHoverBg: 'rgba(0, 0, 0, 0.04)', nodeSelectedBg: 'rgba(25, 118, 210, 0.08)',
        titleHeight: 32, indentSize: 24, optionSelectedBg: 'rgba(25, 118, 210, 0.08)',
        optionActiveBg: 'rgba(0, 0, 0, 0.04)',
      },
      Typography: {
        titleMarginTop: '1.2em', titleMarginBottom: '0.35em',
      },
      Upload: {
        actionsColor: 'rgba(0, 0, 0, 0.6)', colorPrimaryHover: '#42a5f5',
      },
    },
  },
  // 海拔规格 · mui · 主色 #1976d2 · 圆角 4 · LIGHT
  'bootstrap': {
    algorithm: antdTheme.defaultAlgorithm,
    token: {
      borderRadius: 4, borderRadiusLG: 6, colorInfo: '#3a87ad',
    },
    components: {
      Tooltip: {
        fontSize: 12,
      },
      Checkbox: {
        colorBorder: '#666', borderRadius: 2, algorithm: true,
      },
      Radio: {
        colorBorder: '#666', borderRadius: 2, algorithm: true,
      },
      Notification: {
        colorSuccessBg: '#dff0d8', colorErrorBg: '#f2dede', colorInfoBg: '#d9edf7',
        colorWarningBg: '#fcf8e3',
      },
      Layout: {
        bodyBg: '#f8f9fa', footerBg: '#f8f9fa', headerBg: '#ffffff', headerColor: '#212529',
        siderBg: '#ffffff', triggerBg: '#e9ecef', triggerColor: '#212529',
      },
      Menu: {
        activeBarBorderWidth: 0, itemBg: 'transparent', subMenuItemBg: 'transparent',
      },
      Progress: {
        circleTextColor: '#212529', defaultColor: '#337ab7', remainingColor: '#f5f5f5',
      },
    },
  },
  // 紧凑描边 · bootstrap · 主色 #1677ff · 圆角 4 · LIGHT
  'lark': {
    algorithm: antdTheme.defaultAlgorithm,
    token: {
      colorPrimary: '#00B96B', borderRadius: 4,
    },
    components: {
      Layout: {
        bodyBg: '#f7fbf8', footerBg: '#f7fbf8', headerBg: '#ffffff', headerColor: '#1f2329',
        siderBg: '#ffffff', triggerBg: '#eff7f2', triggerColor: '#1f2329',
      },
      Menu: {
        activeBarBorderWidth: 0, itemBg: 'transparent', subMenuItemBg: 'transparent',
      },
      Progress: {
        circleTextColor: '#1f2329', defaultColor: '#00B96B',
        remainingColor: 'rgba(0, 185, 107, 0.12)',
      },
    },
  },
  // 翠绿 · lark · 主色 #00b96b · 圆角 4 · LIGHT
  'blossom': {
    algorithm: antdTheme.defaultAlgorithm,
    token: {
      colorPrimary: '#ED4192', borderRadius: 16,
    },
    components: {
      Layout: {
        bodyBg: '#fff4fa', footerBg: '#fff4fa', headerBg: '#ffffff', headerColor: '#3f2330',
        siderBg: '#fff7fb', triggerBg: '#ffe4f0', triggerColor: '#ED4192',
      },
      Menu: {
        activeBarBorderWidth: 0, itemBg: 'transparent', subMenuItemBg: 'transparent',
      },
      Progress: {
        circleTextColor: '#3f2330', defaultColor: '#ED4192',
        remainingColor: 'rgba(237, 65, 146, 0.14)',
      },
    },
  },
  // 品红 · blossom · 主色 #ed4192 · 圆角 16 · LIGHT
  'glass': {
    algorithm: antdTheme.defaultAlgorithm,
    token: {
      borderRadius: 12, borderRadiusLG: 12, borderRadiusSM: 12, borderRadiusXS: 12,
      motionDurationSlow: '0.2s', motionDurationMid: '0.1s', motionDurationFast: '0.05s',
    },
    components: {
      Button: {
        primaryShadow: 'none', dangerShadow: 'none', defaultShadow: 'none',
        colorError: '#ff7875', colorErrorHover: '#ffa39e', colorErrorActive: '#ff4d4f',
        colorErrorBg: 'rgba(255, 120, 117, 0.1)',
        colorErrorBgFilledHover: 'rgba(255, 120, 117, 0.16)',
        colorErrorBgActive: 'rgba(255, 120, 117, 0.12)',
        colorErrorBorder: 'rgba(255, 120, 117, 0.24)',
        colorErrorBorderHover: 'rgba(255, 120, 117, 0.32)', colorErrorText: '#ff7875',
        colorErrorTextHover: '#ffa39e', colorErrorTextActive: '#ff4d4f',
        // 常态底全透明，悬停/按下才浮起一层白。改 token 而不是行内 background：
        // 后者会把 defaultHoverBg / defaultActiveBg 一起压掉，状态就不再由 antd 驱动
        defaultBg: 'transparent', defaultBorderColor: 'rgba(255, 255, 255, 0.1)',
        defaultHoverBg: 'rgba(255, 255, 255, 0.2)',
        defaultHoverBorderColor: 'rgba(255, 255, 255, 0.1)',
        defaultActiveBg: 'rgba(255, 255, 255, 0.1)',
        defaultActiveBorderColor: 'rgba(255, 255, 255, 0.18)',
      },
      Notification: {
        colorSuccessBg: 'rgba(183, 235, 143, 0.18)', colorErrorBg: 'rgba(255, 120, 117, 0.16)',
        colorInfoBg: 'rgba(145, 202, 255, 0.18)', colorWarningBg: 'rgba(255, 229, 143, 0.18)',
      },
      Layout: {
        bodyBg: 'rgba(255, 255, 255, 0.12)', footerBg: 'rgba(255, 255, 255, 0.12)',
        headerBg: 'rgba(255, 255, 255, 0.32)', headerColor: 'rgba(0, 0, 0, 0.88)',
        siderBg: 'rgba(255, 255, 255, 0.18)', triggerBg: 'rgba(255, 255, 255, 0.28)',
        triggerColor: 'rgba(0, 0, 0, 0.88)',
      },
      Menu: {
        activeBarBorderWidth: 0, groupTitleColor: 'rgba(0, 0, 0, 0.55)',
        itemActiveBg: 'rgba(255, 255, 255, 0.24)', itemBg: 'transparent',
        itemColor: 'rgba(0, 0, 0, 0.78)', itemHoverBg: 'rgba(255, 255, 255, 0.28)',
        itemHoverColor: 'rgba(0, 0, 0, 0.88)', itemSelectedBg: 'rgba(255, 255, 255, 0.36)',
        itemSelectedColor: 'rgba(0, 0, 0, 0.88)', subMenuItemBg: 'transparent',
        subMenuItemSelectedColor: 'rgba(0, 0, 0, 0.88)',
      },
      Progress: {
        circleTextColor: 'rgba(0, 0, 0, 0.88)', defaultColor: '#1677ff',
        remainingColor: 'rgba(255, 255, 255, 0.28)',
      },
    },
  },
  // 毛玻璃 · glass · 主色 #1677ff · 圆角 12 · LIGHT
  'cartoon': {
    algorithm: antdTheme.defaultAlgorithm,
    token: {
      colorText: '#51463B', colorPrimary: '#225555', colorError: '#DA8787', colorInfo: '#9CD3D3',
      colorInfoBorder: '#225555', colorBorder: '#225555', colorBorderSecondary: '#88BBBB',
      lineWidth: 2, lineWidthBold: 2, borderRadius: 18, borderRadiusLG: 18, borderRadiusSM: 18,
      controlHeightSM: 28, controlHeight: 36, colorBgBase: '#FAFAEE',
    },
    components: {
      Button: {
        primaryShadow: 'none', dangerShadow: 'none', defaultShadow: 'none',
      },
      Modal: {
        boxShadow: 'none',
      },
      Card: {
        colorBgContainer: '#BBAA99',
      },
      Tooltip: {
        borderRadius: 6, colorBorder: '#225555', algorithm: true,
      },
      Select: {
        optionSelectedBg: '#CBC4AF',
      },
      Notification: {
        colorSuccessBg: '#E0EECF', colorErrorBg: '#F3D0C8', colorInfoBg: '#D9EEEE',
        colorWarningBg: '#FFF1B8',
      },
      Layout: {
        bodyBg: '#FAFAEE', footerBg: '#FAFAEE', headerBg: '#F6D878', headerColor: '#51463B',
        siderBg: '#F5E8C0', triggerBg: '#E8D29A', triggerColor: '#51463B',
      },
      Menu: {
        activeBarBorderWidth: 0, itemBg: 'transparent', subMenuItemBg: 'transparent',
      },
      Progress: {
        circleTextColor: '#51463B', defaultColor: '#225555', remainingColor: '#CBC4AF',
      },
    },
  },
  // 粗描边 · cartoon · 主色 #225555 · 圆角 18 · LIGHT
  'illustration': {
    algorithm: antdTheme.defaultAlgorithm,
    token: {
      colorText: '#2C2C2C', colorPrimary: '#52C41A', colorSuccess: '#51CF66',
      colorWarning: '#FFD93D', colorError: '#FA5252', colorInfo: '#4DABF7',
      colorBorder: '#2C2C2C', colorBorderSecondary: '#2C2C2C', lineWidth: 3, lineWidthBold: 3,
      borderRadius: 12, borderRadiusLG: 16, borderRadiusSM: 8, controlHeight: 40,
      controlHeightSM: 34, controlHeightLG: 48, fontSize: 15, fontWeightStrong: 600,
      colorBgBase: '#FFF9F0', colorBgContainer: '#FFFFFF',
    },
    components: {
      Button: {
        primaryShadow: 'none', dangerShadow: 'none', defaultShadow: 'none', fontWeight: 600,
      },
      Modal: {
        boxShadow: 'none',
      },
      Card: {
        /*
         * antd 6 的卡片不读 Card.boxShadow：静息态取 boxShadowTertiary
         * （card/style/index.js:212），可悬停卡片的悬停态取 boxShadowCard（:258）。
         * 两个键都给，悬停时才不会掉回默认的柔和投影。
         */
        boxShadowTertiary: '4px 4px 0 #2C2C2C', boxShadowCard: '4px 4px 0 #2C2C2C',
        colorBgContainer: '#FFF0F6',
      },
      Tooltip: {
        colorBorder: '#2C2C2C', colorBgSpotlight: 'rgba(100, 100, 100, 0.95)', borderRadius: 8,
      },
      Select: {
        optionSelectedBg: 'transparent',
      },
      Slider: {
        dotBorderColor: '#237804', dotActiveBorderColor: '#237804',
        colorPrimaryBorder: '#237804', colorPrimaryBorderHover: '#237804',
      },
      Notification: {
        colorSuccessBg: '#F6FFED', colorErrorBg: '#FFF1F0', colorInfoBg: '#E6F4FF',
        colorWarningBg: '#FFFBE6',
      },
      Layout: {
        bodyBg: '#FFF9F0', footerBg: '#FFF9F0', headerBg: '#FFFFFF', headerColor: '#2C2C2C',
        siderBg: '#FFF0F6', triggerBg: '#FFE7BA', triggerColor: '#2C2C2C',
      },
      Menu: {
        activeBarBorderWidth: 0, itemBg: 'transparent', subMenuItemBg: 'transparent',
      },
      Progress: {
        circleTextColor: '#2C2C2C', defaultColor: '#52C41A', remainingColor: '#D9F7BE',
      },
    },
  },
  // 硬阴影 · illustration · 主色 #52c41a · 圆角 12 · LIGHT
  'geek': {
    algorithm: antdTheme.darkAlgorithm,
    token: {
      borderRadius: 0, lineWidth: 2, colorPrimary: '#39ff14', colorText: '#39ff14',
      colorInfo: '#39ff14', controlHeightSM: 26, controlHeight: 34,
    },
    components: {
      Notification: {
        colorSuccessBg: 'rgba(57, 255, 20, 0.08)', colorErrorBg: 'rgba(255, 77, 79, 0.12)',
        colorInfoBg: 'rgba(57, 255, 20, 0.08)', colorWarningBg: 'rgba(250, 219, 20, 0.12)',
      },
      Layout: {
        bodyBg: '#030603', footerBg: '#030603', headerBg: '#051105', headerColor: '#39ff14',
        siderBg: '#030603', triggerBg: '#051105', triggerColor: '#39ff14',
      },
      Menu: {
        darkGroupTitleColor: 'rgba(57, 255, 20, 0.45)', darkItemBg: 'transparent',
        darkItemColor: 'rgba(57, 255, 20, 0.72)', darkItemHoverBg: 'rgba(57, 255, 20, 0.12)',
        darkItemHoverColor: '#39ff14', darkItemSelectedBg: '#39ff14',
        // 选中底色是荧光绿本身，文字必须压成近黑才读得出来。用 token 而非手写 CSS：
        // 手写选择器与 .ant-menu-dark .ant-menu-item-selected 特异性相同，胜负取决于注入顺序
        darkItemSelectedColor: '#041004', darkPopupBg: '#030603',
        darkSubMenuItemBg: 'transparent',
      },
      Progress: {
        circleTextColor: '#39ff14', defaultColor: '#39ff14',
        remainingColor: 'rgba(57, 255, 20, 0.18)',
      },
    },
  },
  // 霓虹暗色 · geek · 主色 #33dc14 · 圆角 0 · DARK
};

const BY_ID = new Map<string, PresetId>(Object.keys(CONTRACTS).map((id) => [id, id as PresetId]));

export const PRESET_IDS = Object.keys(CONTRACTS) as PresetId[];

export function isPresetId(value: unknown): value is PresetId {
  return typeof value === 'string' && BY_ID.has(value);
}

/** 未知 code 一律回落出厂基线，绝不抛错 —— 库里可能留着已下线的预设 code。 */
export function presetOf(id: string | null | undefined): PresetId {
  return (id && BY_ID.get(id)) || DEFAULT_PRESET;
}

/**
 * 取预设的完整 antd 配置。
 *
 * 每次返回**新对象**：调用方会在解析后回填对比度校正（Menu/Tabs/Button 等），
 * 共享同一份引用会让上一次的回填污染下一次。
 */
export function presetThemeOf(id: PresetId): ThemeConfig {
  const c = CONTRACTS[id];
  return {
    algorithm: c.algorithm,
    token: { ...(c.token ?? {}) },
    components: Object.fromEntries(
      Object.entries(c.components ?? {}).map(([name, tokens]) => [name, { ...tokens }]),
    ) as ThemeConfig['components'],
  };
}

/**
 * 预设锁定的明暗档；{@code undefined} = 跟随品牌 colorScheme 与操作员的本机选择。
 *
 * <p>只有 mono 基线返回 undefined。其余 14 套都声明了明确算法，且它们的
 * {@code components.Layout} 把 bodyBg / siderBg 写成了具体的浅色或深色值 ——
 * 换算法只改全局中性色，改不动那些硬写的组件级底色，强行切档会得到深底浅字混浅底深字。
 * 所以选了预设就由预设说了算，入口要说明原因并给出回到 mono 的出口。</p>
 */
export function presetForcedMode(id: PresetId): 'light' | 'dark' | undefined {
  if (id === 'mono') {
    return undefined;
  }
  return CONTRACTS[id].algorithm === antdTheme.darkAlgorithm ? 'dark' : 'light';
}

/**
 * 预设的中文名，与后端 BrandThemeCatalog 的 name 逐字一致。
 *
 * <p>目录接口 {@code GET /api/v1/brand/themes} 也带 name，品牌配置页取的是接口返回值。
 * 这里再存一份只为一处：偏好抽屉要显示「当前观感」，那是个纯展示的本机抽屉，
 * 为它去请求一个需要 brand:read 权限的接口，会让没有该权限的操作员看到一次 403。
 * 改名时两处一起改，BrandThemeCatalogTest 校验后端那 15 个名称。</p>
 */
const PRESET_LABELS: Record<PresetId, string> = {
  mono: '简约黑白',
  antd: '拂晓蓝',
  dark: '暗色',
  v4: '晴空蓝',
  serene: '暖棕',
  lark: '翠绿',
  blossom: '品红',
  shadcn: '中性描边',
  lobe: '递进投影',
  mui: '海拔规格',
  bootstrap: '紧凑描边',
  glass: '毛玻璃',
  cartoon: '粗描边',
  illustration: '硬阴影',
  geek: '霓虹暗色',
};

export function presetLabel(id: PresetId): string {
  return PRESET_LABELS[id];
}
