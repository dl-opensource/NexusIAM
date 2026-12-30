import { theme as antdTheme, type ConfigProviderProps } from 'antd';
import type { PresetId } from './presets';

/**
 * 预设的组件语义层（ConfigProvider 的 classNames / styles / arrow / wave）。
 *
 * <p>与 {@link ./presets} 的 token 契约互补：token 只能表达 antd 认识的取值（色阶、圆角、
 * 投影、控件高度），而 `backdrop-filter`、`color-mix()` 半透明底、硬阴影偏移、
 * `text-transform: uppercase`、点击涟漪这些表达不出来，只能走组件语义槽。</p>
 *
 * <p><b>为什么用 styles 而不是写 CSS。</b>语义 styles 落成行内样式：
 * <ul>
 *   <li>不必与 antd 的选择器比特异性。`:where(.css-hash)` 只把哈希类降到 0，余下部分仍是
 *       正常特异性，状态选择器能到 (0,4,0)；手写 CSS 想赢就得堆 `!important`，
 *       而那会连 token 驱动的悬停态一起压掉。</li>
 *   <li>浮层跟着走：Modal / Dropdown / Tooltip 渲染在 body 下的 portal 里，
 *       语义槽由 ConfigProvider 下发，不依赖祖先选择器。</li>
 *   <li>预览自动同款：缩略图套同一个 ConfigProvider，无需给预览容器补作用域属性。</li>
 * </ul>
 * 代价是行内样式会覆盖同一属性上的 `:hover`，所以这里只放<b>静态</b>属性。
 * 随状态变的（按钮渐变、插画按钮的位移与硬阴影、玻璃的 Segmented 滑块）留在 presets.css，
 * 那里能把基态与悬停态写在同一条规则里。</p>
 *
 * <p>取值一律读解析后的 token，不另抄字面量：租户改了主色或圆角，这一层要跟着变。</p>
 */

type Token = ReturnType<typeof antdTheme.getDesignToken>;

/** 只取这一层真的会写到的那些组件槽，避免把整个 ConfigProviderProps 摊开。 */
export type PresetProps = Pick<
  ConfigProviderProps,
  | 'alert' | 'button' | 'card' | 'cascader' | 'colorPicker' | 'datePicker' | 'dropdown'
  | 'input' | 'inputNumber' | 'mentions' | 'message' | 'modal' | 'notification' | 'otp'
  | 'popconfirm' | 'popover' | 'progress' | 'select' | 'switch' | 'tag' | 'textArea'
  | 'timePicker' | 'tooltip' | 'treeSelect' | 'wave'
>;

const NONE: PresetProps = {};

/** 描边 shorthand：宽度与颜色都取自当前解析结果，租户改 lineWidth 时这一层跟着走。 */
function borderOf(token: Token): string {
  return `${token.lineWidth}px ${token.lineType} ${token.colorBorder}`;
}

/**
 * 点击涟漪：从落点向外扩散一个白色圆点，375ms 后淡出。
 *
 * <p>直接用 requestAnimationFrame，不引入额外依赖。</p>
 *
 * <p>只在 Button 上生效，且尊重系统的「减少动态效果」：前庭敏感用户不该看到扩散动画。</p>
 */
const showRipple: NonNullable<ConfigProviderProps['wave']>['showEffect'] = (node, info) => {
  if (info.component !== 'Button' || !node.isConnected) {
    return;
  }
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    return;
  }
  const { borderWidth } = getComputedStyle(node);
  const inset = Number.parseFloat(borderWidth) || 0;
  const holder = document.createElement('div');
  holder.style.cssText = `position:absolute;inset:${-inset}px;border-radius:inherit;z-index:999;pointer-events:none;overflow:hidden;`;
  const dot = document.createElement('div');
  const size = 0;
  dot.style.cssText = `position:absolute;border-radius:50%;background:rgba(255,255,255,0.55);width:${size}px;height:${size}px;opacity:1;left:${info.event.offsetX}px;top:${info.event.offsetY}px;transform:translate3d(-50%,-50%,0);transition:all 375ms cubic-bezier(0,0,0.2,1);`;
  holder.appendChild(dot);
  node.appendChild(holder);
  requestAnimationFrame(() => {
    dot.style.width = '200px';
    dot.style.height = '200px';
    dot.style.opacity = '0';
  });
  dot.addEventListener('transitionend', () => holder.remove(), { once: true });
};

/** 毛玻璃：半透明底、12px 背景模糊、三层内高光。 */
function glassProps(token: Token): PresetProps {
  const shadow = '0 8px 24px rgba(85, 85, 85, 0.1), inset 0 0 5px 2px rgba(255, 255, 255, 0.3), inset 0 5px 2px rgba(255, 255, 255, 0.2)';
  const tint = (percent: number) => `color-mix(in srgb, ${token.colorBgContainer} ${percent}%, transparent)`;
  const blur = { backdropFilter: 'blur(12px)', WebkitBackdropFilter: 'blur(12px)' } as const;
  // 输入类控件不施加模糊：光标与选区在模糊层上清晰度下降
  const flat = { background: tint(15), boxShadow: shadow };
  const glass = { ...flat, ...blur };
  const popup = { ...glass, borderRadius: token.borderRadiusLG };
  return {
    card: { styles: { root: { background: tint(40), ...blur, boxShadow: shadow } } },
    modal: { styles: { container: flat } },
    alert: { styles: { root: flat } },
    colorPicker: { arrow: false, styles: { root: flat } },
    dropdown: { styles: { root: popup } },
    select: { styles: { root: flat, popup: { root: glass } } },
    cascader: { styles: { root: flat, popup: { root: glass } } },
    treeSelect: { styles: { root: flat, popup: { root: glass } } },
    datePicker: { styles: { root: flat, popup: { container: glass } } },
    timePicker: { styles: { root: flat, popup: { container: glass } } },
    input: { styles: { root: flat } },
    inputNumber: { styles: { root: flat } },
    textArea: { styles: { root: flat } },
    mentions: { styles: { root: flat } },
    popover: { styles: { container: glass } },
    popconfirm: { styles: { container: glass } },
    notification: { styles: { root: { background: tint(25), ...blur, boxShadow: shadow } } },
    switch: { styles: { root: { boxShadow: shadow, border: 'none' } } },
    progress: { styles: { rail: { height: 12 }, track: { height: 12, boxShadow: shadow } } },
  };
}

/** 粗描边：2px 描边，色值取主色。 */
function cartoonProps(token: Token): PresetProps {
  const border = borderOf(token);
  const line = `${token.lineWidth}px`;
  return {
    modal: { styles: { container: { border } } },
    popover: { styles: { container: { border } } },
    popconfirm: { styles: { container: { border } } },
    colorPicker: { arrow: false },
    notification: { styles: { root: { border, boxShadow: 'none' } } },
    progress: {
      styles: {
        rail: { height: 16, border },
        // 负外边距把轨道拉回轨道框内，否则两条 2px 描边会叠成 4px
        track: { height: 16, border, marginInlineStart: `calc(-1 * ${line})`, marginBlockStart: `calc(-1 * ${line})` },
      },
    },
  };
}

/** 硬阴影：3px 描边 + 4px 硬阴影偏移。 */
function illustrationProps(token: Token): PresetProps {
  const border = borderOf(token);
  const box = { border, boxShadow: `4px 4px 0 ${token.colorBorder}` };
  const popup = { ...box, borderRadius: token.borderRadiusLG, backgroundColor: token.colorBgContainer };
  const uppercase = { fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.5px' } as const;
  return {
    // boxShadow 留给 CSS：悬停时阴影要跟着位移一起变，行内值会把悬停态压死
    button: { styles: { root: { border, ...uppercase } } },
    modal: { styles: { container: box } },
    alert: { styles: { root: { border } } },
    colorPicker: { arrow: false, styles: { root: box } },
    popover: { styles: { container: box } },
    popconfirm: { styles: { container: box } },
    tooltip: { arrow: false, styles: { root: { padding: token.padding }, container: box } },
    dropdown: { styles: { root: popup } },
    select: { styles: { root: box, popup: { root: popup } } },
    cascader: { styles: { root: box, popup: { root: popup } } },
    treeSelect: { styles: { root: box, popup: { root: popup } } },
    input: { styles: { root: box } },
    textArea: { styles: { root: box } },
    mentions: { styles: { root: box } },
    inputNumber: { styles: { root: box, actions: { width: 12 } } },
    notification: { styles: { root: box, title: uppercase } },
    progress: {
      styles: {
        rail: { height: 16, border, boxShadow: `2px 2px 0 ${token.colorBorder}` },
        track: { height: 10, border: 'none' },
      },
    },
  };
}

/** 霓虹暗色：霓虹描边与内外发光。 */
function geekProps(token: Token): PresetProps {
  const neon = {
    border: `${token.lineWidth}px solid ${token.colorPrimary}`,
    boxShadow: `0 0 3px ${token.colorPrimary}, inset 0 0 10px ${token.colorPrimary}`,
  };
  const glow = { textShadow: `0 0 5px color-mix(in srgb, currentColor 50%, transparent)` };
  return {
    modal: {
      styles: {
        container: { ...neon, padding: 0 },
        header: { padding: `${token.padding}px ${token.paddingLG}px` },
        body: { padding: `${token.padding}px ${token.paddingLG}px` },
        footer: { padding: `${token.padding}px ${token.paddingLG}px` },
      },
    },
    // 实心按钮相反：底色本身即荧光绿，再叠加发光描边会使边界无法分辨
    button: {
      styles: ({ props }) => ({
        root: props.variant === 'solid' || props.type === 'primary'
          ? { border: 'none', fontWeight: 'bolder', ...(props.danger ? { boxShadow: `0 0 5px ${token.colorError}` } : {}) }
          : { ...neon, ...glow },
      }),
    },
    alert: { styles: { root: neon } },
    colorPicker: { arrow: false, styles: { root: neon, body: { pointerEvents: 'none' } } },
    select: { styles: { root: neon, popup: { root: neon } } },
    cascader: { styles: { root: neon, popup: { root: neon } } },
    treeSelect: { styles: { root: neon, popup: { root: neon } } },
    datePicker: { styles: { root: neon, popup: { container: neon } } },
    timePicker: { styles: { root: neon, popup: { container: neon } } },
    input: { styles: { root: neon } },
    textArea: { styles: { root: neon } },
    mentions: { styles: { root: neon } },
    inputNumber: { styles: { root: neon } },
    tooltip: {
      arrow: false,
      styles: { root: { padding: token.padding }, container: { ...neon, color: token.colorPrimary } },
    },
    popover: { styles: { container: neon } },
    popconfirm: { styles: { container: neon } },
    notification: { styles: { root: neon, title: glow } },
    progress: { styles: { track: { backgroundColor: token.colorPrimary } } },
  };
}

/** 海拔规格：海拔投影、字号与涟漪。字族由全局 token 提供，这里不重复声明。 */
function muiProps(token: Token): PresetProps {
  const elevation = '0px 2px 1px -1px rgba(0,0,0,0.2),0px 1px 1px 0px rgba(0,0,0,0.14),0px 1px 3px 0px rgba(0,0,0,0.12)';
  const field = { borderColor: 'rgba(0, 0, 0, 0.23)', borderRadius: 4, boxShadow: 'none' };
  const alertTone: Record<string, { color: string; background: string }> = {
    success: { color: 'rgb(30, 70, 32)', background: 'rgb(237, 247, 237)' },
    warning: { color: 'rgb(102, 60, 0)', background: 'rgb(255, 244, 229)' },
    error: { color: 'rgb(95, 33, 32)', background: 'rgb(253, 237, 237)' },
    info: { color: 'rgb(1, 67, 97)', background: 'rgb(229, 246, 253)' },
  };
  const flatPopup = { borderRadius: 4, boxShadow: 'none' };
  return {
    wave: { showEffect: showRipple },
    button: {
      styles: ({ props }) => {
        const size = props.size === 'large' ? 15 : props.size === 'small' ? 13 : 14;
        const solid = props.type === 'primary' || props.type === 'dashed' || props.danger;
        return {
          root: {
            letterSpacing: 0,
            fontSize: size,
            ...(solid ? { fontWeight: 500, lineHeight: 1.75 } : {}),
            ...(solid && props.shape !== 'circle' ? { minWidth: 64 } : {}),
            ...(solid && props.children ? { textTransform: 'uppercase' } : {}),
            ...(props.type === 'dashed' ? { borderStyle: 'solid', borderColor: 'rgba(25, 118, 210, 0.5)', color: '#1976d2' } : {}),
            ...(props.danger && props.type !== 'dashed'
              ? (props.children ? { background: '#d32f2f', borderColor: '#d32f2f', color: '#fff' } : { color: '#d32f2f' })
              : {}),
          },
          icon: { fontSize: props.size === 'large' ? 22 : 18 },
        };
      },
    },
    // 卡片海拔走 Card.boxShadowTertiary token（静息态那个键），不在这里行内覆盖
    input: {
      styles: ({ props }) => ({
        root: props.status === 'error' ? { ...field, borderColor: '#d32f2f' } : field,
        input: { fontSize: 14, lineHeight: props.size === 'small' ? '32px' : 1.4375 },
      }),
    },
    textArea: { styles: { root: field, textarea: { fontSize: 14, lineHeight: 1.4375 } } },
    mentions: { styles: { root: field, textarea: { fontSize: 14, lineHeight: 1.4375 } } },
    inputNumber: { styles: { root: { ...field, fontSize: 14, lineHeight: 1.43 }, input: { fontSize: 14, lineHeight: 1.43 } } },
    select: { styles: { popup: { root: { paddingBlock: 8 } } } },
    datePicker: { styles: { root: field, popup: { root: { ...flatPopup, filter: 'none' } } } },
    timePicker: { styles: { root: field, popup: { root: { ...flatPopup, filter: 'none' } } } },
    modal: {
      styles: ({ props }) => ({
        root: { boxShadow: 'none' },
        container: { background: token.colorBgContainer, borderRadius: 4, boxShadow: props.open === false ? 'none' : elevation },
        mask: { background: 'rgba(0, 0, 0, 0.5)' },
      }),
    },
    alert: {
      styles: ({ props }) => ({
        root: { borderRadius: 4, borderColor: 'transparent', fontSize: 14, lineHeight: 1.43, ...(alertTone[props.type ?? 'info'] ?? alertTone.info) },
        title: { color: 'inherit', fontWeight: 500 },
        description: { color: 'inherit' },
      }),
    },
    colorPicker: {
      styles: {
        root: { borderColor: 'rgba(0, 0, 0, 0.23)', borderRadius: 4, height: 36, minHeight: 36, fontSize: 14, lineHeight: '20px' },
        body: { flex: '0 0 28px', width: 28, height: 28, minWidth: 28, borderRadius: 2, boxShadow: 'inset 0 0 0 1px rgba(0,0,0,0.12)' },
        content: { borderRadius: 2 },
        description: { marginInlineStart: 8, marginInlineEnd: 8, fontSize: 14, lineHeight: '20px' },
        popup: { root: { ...flatPopup, filter: 'none' } },
      },
    },
    progress: { styles: ({ props }) => (props.type === 'line' ? { rail: { height: 4 }, track: { height: 4 } } : {}) },
    notification: {
      styles: {
        root: { borderRadius: 4 },
        title: { fontSize: 16, fontWeight: 500, lineHeight: 1.5 },
        description: { lineHeight: 1.43 },
      },
    },
    otp: { styles: { input: { width: 36, height: 36, borderColor: 'rgba(0, 0, 0, 0.23)', borderRadius: 4, fontSize: 14, lineHeight: '20px' } } },
    message: { styles: { root: { borderRadius: 4, background: '#212121', color: '#fff' } } },
    tooltip: {
      arrow: false,
      styles: {
        container: {
          minHeight: 0, padding: '4px 8px', borderRadius: 4,
          background: 'rgba(97, 97, 97, 0.92)', color: '#fff',
          fontSize: 11, lineHeight: '16px', boxShadow: 'none',
        },
      },
    },
    popover: {
      styles: {
        root: { borderRadius: 4, boxShadow: 'none' },
        container: { padding: 16, borderRadius: 4, boxShadow: 'none', fontSize: 14, lineHeight: 1.43 },
        title: { padding: 0, borderBottom: 0, fontSize: 16, fontWeight: 500 },
        content: { padding: 0 },
      },
    },
    popconfirm: { styles: { root: { borderRadius: 4, boxShadow: 'none' }, container: { borderRadius: 4, boxShadow: 'none' } } },
    tag: { styles: { root: { borderRadius: 11 } } },
  };
}

/** shadcn：只补 token 表达不出的字重与缓动，配色已由 Button / Input / Select 的组件 token 给出。 */
function shadcnProps(): PresetProps {
  const ease = 'all 0.2s cubic-bezier(0.4, 0, 0.2, 1)';
  return {
    button: { styles: { root: { fontWeight: 500, transition: ease } } },
    input: { styles: { root: { transition: ease } } },
    inputNumber: { styles: { root: { transition: ease } } },
    select: { styles: { root: { transition: ease } } },
    notification: { styles: { title: { fontWeight: 600 } } },
  };
}

/**
 * 紧凑描边：渐变按钮、内高光、分隔线明确的弹窗三段。
 *
 * <p>按钮与下拉项的悬停渐变是**状态相关**的，留在 presets.css；这里只放静态部分。</p>
 */
function bootstrapProps(token: Token): PresetProps {
  const border = `${token.lineWidth}px ${token.lineType} color-mix(in srgb, ${token.colorBorder} 80%, #000)`;
  const pad = `${token.padding}px ${token.paddingLG}px`;
  const popup = { border, borderRadius: token.borderRadiusLG, backgroundColor: token.colorBgContainer };
  return {
    // 该预设按键以渐变与内高光表达按下状态，再叠加扩散水纹会形成两套不一致的视觉语言
    wave: { disabled: true },
    modal: {
      styles: {
        container: { border, padding: 0, borderRadius: token.borderRadiusLG },
        header: { borderBottom: `${token.lineWidth}px ${token.lineType} ${token.colorSplit}`, padding: pad },
        body: { padding: pad },
        footer: {
          borderTop: `${token.lineWidth}px ${token.lineType} ${token.colorSplit}`,
          padding: pad,
          backgroundColor: token.colorBgContainerDisabled,
          boxShadow: `inset 0 1px 0 ${token.colorBgContainer}`,
        },
      },
    },
    alert: { styles: { root: { color: token.colorInfoText, textShadow: '0 1px 0 rgba(255, 255, 255, 0.8)' } } },
    colorPicker: { arrow: false, styles: { root: { border }, popup: { root: popup } } },
    dropdown: { styles: { root: popup, item: { borderRadius: 0, transition: 'none' } } },
    select: { styles: { root: { border }, popup: { root: { ...popup, paddingInline: 0 }, listItem: { borderRadius: 0, transition: 'none' } } } },
    notification: {
      styles: {
        root: { border, borderRadius: token.borderRadiusLG, boxShadow: `inset 0 1px 0 rgba(255, 255, 255, 0.6), 0 2px 4px rgba(0, 0, 0, 0.16)` },
      },
    },
    switch: { styles: { root: { boxShadow: 'inset 0 1px 3px rgba(0, 0, 0, 0.4)' } } },
    progress: { styles: { rail: { height: 20, borderRadius: token.borderRadiusSM }, track: { height: 20, borderRadius: token.borderRadiusSM } } },
  };
}

/**
 * 取一套预设的组件语义层。
 *
 * <p>其余 8 套（简约黑白 / 拂晓蓝 / 暗色 / 晴空蓝 / 暖棕 / 翠绿 / 品红 / 递进投影）
 * 观感全部由 token 表达，不需要语义层，返回同一个空对象。</p>
 */
export function presetProps(id: PresetId, token: Token): PresetProps {
  switch (id) {
    case 'glass': return glassProps(token);
    case 'cartoon': return cartoonProps(token);
    case 'illustration': return illustrationProps(token);
    case 'geek': return geekProps(token);
    case 'mui': return muiProps(token);
    case 'shadcn': return shadcnProps();
    case 'bootstrap': return bootstrapProps(token);
    default: return NONE;
  }
}