import { useMemo, type ReactNode } from 'react';
import { Button, Drawer, Divider, Popconfirm, Radio, Select, Slider, Space, Switch, Tag, Typography } from 'antd';
import { QuestionCircleOutlined, SearchOutlined } from '@ant-design/icons';
import { LayoutPreview } from '@/layouts/shellParts';
import {
  DENSITY_OPTIONS,
  LAYOUT_LIMITS,
  LAYOUT_OPTIONS,
  usePreferences,
  type ConsolePreferences,
  type DensityId,
  type WidgetPrefs,
} from '@/store/preferences';
import { localeLabel, useI18n } from '@/store/i18n';
import { useThemeMode } from '@/store/theme';
import type { ThemeMode } from '@/theme/tokens';
import { presetLabel } from '@/theme/presets';

export interface PreferencesDrawerProps {
  open: boolean;
  onClose: () => void;
  onOpenShortcuts: () => void;
  onOpenPalette: () => void;
}

/**
 * 界面偏好设置面板（顶栏齿轮、`Ctrl+,`）。
 *
 * <p>所有条目都是**本机观感**：写入 localStorage，不进后端、不跟随账号，更换设备后重新排版
 * 属于正常预期。品牌配色（主色 / 圆角 / 明暗默认值）仍完全由后端下发，两者不重叠。</p>
 *
 * <p>面板中出现的每一项都必须实际影响渲染：外壳只读取该偏好，没有第二处硬编码尺寸。</p>
 */
export function PreferencesDrawer({ open, onClose, onOpenShortcuts, onOpenPalette }: PreferencesDrawerProps) {
  const {
    prefs, setLayout, setNumber, setBreadcrumb, setTabs, setWidgets,
    setFixedHeader, setMenuAccordion, setDensity, setWatermark, reset, dirty,
  } = usePreferences();
  const { mode, setMode, follow, userPicked, brandMode, preset, presetForcesMode } = useThemeMode();
  const { locale, locales, setLocale } = useI18n();

  const widgetToggles = useMemo(
    () =>
      [
        { key: 'search', label: '页面搜索', help: '命令面板，与侧栏同一套权限过滤' },
        { key: 'refresh', label: '刷新', help: '重新挂载当前页面，页内状态会丢失' },
        { key: 'fullscreen', label: '全屏', help: '浏览器不支持时该项自动不显示' },
        { key: 'language', label: '语言切换', help: '仅在租户启用两种以上语言时显示' },
        { key: 'theme', label: '明暗切换', help: '三档：亮 / 暗 / 跟随品牌配色' },
        { key: 'shortcuts', label: '快捷键帮助', help: '只在桌面宽度出现' },
      ] as { key: keyof WidgetPrefs; label: string; help: string }[],
    [],
  );

  /** 计算属性名会被 TS 视为索引用法，这里回写一段 Partial 即可，无需把六个开关拆成六条分支。 */
  const toggleWidget = (key: keyof WidgetPrefs, next: boolean) => setWidgets({ [key]: next } as Partial<WidgetPrefs>);

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title="界面偏好设置"
      size={400}
      placement="right"
      styles={{ body: { paddingTop: 4 } }}
      extra={
        <Popconfirm
          title="恢复默认偏好？"
          description="布局、尺寸、面包屑、标签页与小部件的开关都会回到出厂值，明暗模式与语言不受影响。"
          onConfirm={reset}
          okText="恢复"
          cancelText="取消"
        >
          <Button size="small" disabled={!dirty}>
            恢复默认
          </Button>
        </Popconfirm>
      }
    >
      <Section title="布局">
        <div className="nx-prefs-layouts">
          {LAYOUT_OPTIONS.map((option) => (
            <label
              key={option.id}
              className={`nx-prefs-layout${prefs.layout === option.id ? ' nx-prefs-layout--active' : ''}`}
            >
              <input
                type="radio"
                name="console-layout"
                value={option.id}
                checked={prefs.layout === option.id}
                onChange={() => setLayout(option.id)}
              />
              <LayoutPreview shape={option.shape} />
              <span className="nx-prefs-layout-body">
                <span className="nx-prefs-layout-name">{option.label}</span>
                <span className="nx-prefs-layout-desc">{option.description}</span>
              </span>
            </label>
          ))}
        </div>
        <Typography.Paragraph type="secondary" className="nx-prefs-note">
          窄屏（不足 768px）下五种布局都退化为「顶栏 + 抽屉式菜单」，这不由偏好决定：
          手机宽度里放不下任何一列导航。不足 992px 时侧栏自动收成图标窄列，
          混合垂直的分组菜单也会让出第二排 —— 与工具挤同一排时它只剩十几像素宽。
        </Typography.Paragraph>
      </Section>

      <Section title="侧边栏">
        <Field label={`宽度 ${prefs.siderWidth}px`}>
          {sliderValue(prefs.siderWidth, LAYOUT_LIMITS.siderWidth, (next) => setNumber('siderWidth', next))}
        </Field>
        <Field label={`折叠后宽度 ${prefs.siderCollapsedWidth}px`}>
          {sliderValue(
            prefs.siderCollapsedWidth,
            LAYOUT_LIMITS.siderCollapsedWidth,
            (next) => setNumber('siderCollapsedWidth', next),
          )}
        </Field>
        <Typography.Paragraph type="secondary" className="nx-prefs-note">
          双列菜单这一档是「折叠宽 + 页面列宽」两段相加，折叠时只留分组图标窄列。
        </Typography.Paragraph>
        <SwitchRow
          label="分组互斥展开"
          help="手风琴：展开一个分组就收起其它分组"
          checked={prefs.menuAccordion}
          onChange={setMenuAccordion}
        />
      </Section>

      <Section title="顶栏">
        <Field label={`高度 ${prefs.headerHeight}px`}>
          {sliderValue(prefs.headerHeight, LAYOUT_LIMITS.headerHeight, (next) => setNumber('headerHeight', next))}
        </Field>
        <SwitchRow
          label="顶栏吸顶"
          help="关掉后整页一起滚动，顶栏会随内容划出视野"
          checked={prefs.fixedHeader}
          onChange={setFixedHeader}
        />
      </Section>

      <Section title="面包屑">
        <SwitchRow
          label="显示面包屑"
          checked={prefs.breadcrumb.show}
          onChange={(next) => setBreadcrumb({ show: next })}
        />
        <SwitchRow
          label="首项为首页"
          help="关闭后直接从分组名开始"
          checked={prefs.breadcrumb.showHome}
          onChange={(next) => setBreadcrumb({ showHome: next })}
          disabled={!prefs.breadcrumb.show}
        />
        <SwitchRow
          label="层级带图标"
          help="窄屏下该列会先被省略号截断"
          checked={prefs.breadcrumb.showIcon}
          onChange={(next) => setBreadcrumb({ showIcon: next })}
          disabled={!prefs.breadcrumb.show}
        />
      </Section>

      <Section title="标签页">
        <SwitchRow
          label="显示标签页栏"
          help="记录打开过的页面，点标签即跳转"
          checked={prefs.tabs.show}
          onChange={(next) => setTabs({ show: next })}
        />
        <SwitchRow
          label="标签带图标"
          checked={prefs.tabs.showIcon}
          onChange={(next) => setTabs({ showIcon: next })}
          disabled={!prefs.tabs.show}
        />
        <SwitchRow
          label="刷新后保留"
          help="关掉后标签只活在本次会话"
          checked={prefs.tabs.persist}
          onChange={(next) => setTabs({ persist: next })}
          disabled={!prefs.tabs.show}
        />
        <Field label={`最多保留 ${prefs.tabs.max} 个`}>
          <Slider
            min={LAYOUT_LIMITS.tabsMax.min}
            max={LAYOUT_LIMITS.tabsMax.max}
            value={prefs.tabs.max}
            onChange={(next) => setNumber('max', next as number)}
            marks={marksFor(LAYOUT_LIMITS.tabsMax)}
            disabled={!prefs.tabs.show}
          />
        </Field>
        <Typography.Paragraph type="secondary" className="nx-prefs-note">
          <b>没有页面缓存。</b>标签只是历史路径的快捷入口：切走再切回来会重新挂载、重新取数，
          表单里没保存的内容会丢。
        </Typography.Paragraph>
      </Section>

      <Section title="小部件">
        <Field label="小部件开关">
          {widgetToggles.map((widget) => (
            <SwitchRow
              key={widget.key}
              label={widget.label}
              help={widget.help}
              checked={prefs.widgets[widget.key]}
              onChange={(next) => toggleWidget(widget.key, next)}
            />
          ))}
        </Field>
        <Typography.Paragraph type="secondary" className="nx-prefs-note">
          最后一个「偏好设置」齿轮不在列表内：它是该面板的唯一入口，关闭后没有第二处可恢复。
        </Typography.Paragraph>
      </Section>

      <Section title="外观与语言">
        <Field label="明暗模式">
          <Space orientation="vertical" size={6} style={{ width: '100%' }}>
            <Radio.Group
              size="small"
              value={userPicked ? mode : 'follow'}
              disabled={presetForcesMode}
              onChange={(event) => {
                const next = event.target.value as ThemeMode | 'follow';
                if (next === 'follow') {
                  follow();
                } else {
                  setMode(next);
                }
              }}
              optionType="button"
              buttonStyle="solid"
              options={[
                { label: '亮色', value: 'light' },
                { label: '暗色', value: 'dark' },
                { label: `跟随品牌（${brandMode === 'dark' ? '暗色' : '亮色'}）`, value: 'follow' },
              ]}
            />
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {presetForcesMode
                ? `预设「${presetLabel(preset)}」自带${mode === 'dark' ? '暗' : '亮'}色算法，明暗由它锁定。要自行切换，请在品牌配置里把预设改回「简约黑白」。`
                : '这一档与品牌配色方案有关，因此它不会被「恢复默认」清除：那是租户的配置，不是本机的偏好。'}
            </Typography.Text>
          </Space>
        </Field>
        <Field label="行距密度">
          <Space orientation="vertical" size={6} style={{ width: '100%' }}>
            <Radio.Group
              size="small"
              value={prefs.density}
              onChange={(event) => setDensity(event.target.value as DensityId)}
              optionType="button"
              buttonStyle="solid"
              options={DENSITY_OPTIONS.map((option) => ({ label: option.label, value: option.id }))}
            />
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {DENSITY_OPTIONS.find((option) => option.id === prefs.density)?.description}
              。只改留白与控件尺寸，配色、圆角与描边仍由品牌配置决定。
            </Typography.Text>
          </Space>
        </Field>
        <Field label="界面观感">
          <Space orientation="vertical" size={6} style={{ width: '100%' }}>
            <Tag style={{ margin: 0 }}>{presetLabel(preset)}</Tag>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              圆角、描边与质感由租户在「品牌配置 → 控制台主题」里选定的主题预设决定，全租户一致。
              本机偏好只包含明暗、密度、布局与小部件。
            </Typography.Text>
          </Space>
        </Field>
        <Field label="界面语言">
          <Select
            size="small"
            value={locale}
            onChange={setLocale}
            disabled={locales.length < 2}
            options={locales.map((item) => ({ value: item, label: localeLabel(item) }))}
            style={{ width: 180 }}
          />
        </Field>
        <SwitchRow
          label="操作者水印"
          help="把登录名与租户码淡淡铺在内容层下面，名单或凭据被截图外传时能追到是谁截的"
          checked={prefs.watermark}
          onChange={setWatermark}
        />
        <Typography.Paragraph type="secondary" className="nx-prefs-note">
          {locales.length < 2
            ? `当前只开放了 ${locales[0]} 一种语言，可选列表由租户开启的语言决定。`
            : '切语言会同时作用于登录门户。控制台这一侧吃 console 命名空间的词条：导航标题、面包屑、标签页标题会翻，页面正文仍是内置中文，补一条词条翻一条。'}
        </Typography.Paragraph>
      </Section>

      <Divider style={{ margin: '4px 0 16px' }} />
      <Space>
        <Button icon={<SearchOutlined />} onClick={onOpenPalette}>
          打开命令面板
        </Button>
        <Button icon={<QuestionCircleOutlined />} onClick={onOpenShortcuts}>
          查看快捷键
        </Button>
      </Space>
      <Typography.Paragraph type="secondary" className="nx-prefs-note" style={{ marginTop: 16 }}>
        当前配置：{summaryOf(prefs)}
      </Typography.Paragraph>
    </Drawer>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="nx-prefs-section">
      <div className="nx-prefs-section-title">{title}</div>
      {children}
    </section>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="nx-prefs-field">
      <div className="nx-prefs-field-label">{label}</div>
      {children}
    </div>
  );
}

function SwitchRow({
  label, help, checked, onChange, disabled,
}: {
  label: string;
  help?: string;
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <div className={`nx-prefs-row${disabled ? ' nx-prefs-row--disabled' : ''}`}>
      <div className="nx-prefs-row-text">
        <span>{label}</span>
        {help ? <span className="nx-prefs-row-help">{help}</span> : null}
      </div>
      <Switch size="small" checked={checked} disabled={disabled} onChange={onChange} />
    </div>
  );
}

/** Slider 的刻度只标两端与中点：四个数字挤在一条 300px 的轨上反而谁都看不清。 */
function marksFor(limit: { min: number; max: number }): Record<number, string> {
  const middle = Math.round((limit.min + limit.max) / 2);
  return { [limit.min]: String(limit.min), [middle]: String(middle), [limit.max]: String(limit.max) };
}

/** 像素类滑杆的公用部分：上限与下限只从 LAYOUT_LIMITS 采，保证面板上的区间就是存进去的区间。 */
function sliderValue(value: number, limit: { min: number; max: number }, onChange: (next: number) => void) {
  return (
    <Slider
      min={limit.min}
      max={limit.max}
      value={value}
      onChange={(next) => onChange(next as number)}
      marks={marksFor(limit)}
      tooltip={{ formatter: (next) => `${next}px` }}
    />
  );
}

/** 把当前偏好汇总成一行，便于截图反馈界面状态。 */
function summaryOf(prefs: ConsolePreferences): string {
  const layout = LAYOUT_OPTIONS.find((option) => option.id === prefs.layout)?.label ?? prefs.layout;
  const density = DENSITY_OPTIONS.find((option) => option.id === prefs.density)?.label ?? prefs.density;
  const on = Object.entries(prefs.widgets)
    .filter(([, value]) => value)
    .map(([key]) => key);
  return `${layout} · ${density} · 侧栏 ${prefs.siderWidth}/${prefs.siderCollapsedWidth}px · 顶栏 ${prefs.headerHeight}px${
    prefs.fixedHeader ? ' 吸顶' : ' 不吸顶'
  } · 面包屑${prefs.breadcrumb.show ? '开' : '关'} · 标签页${prefs.tabs.show ? `开（${prefs.tabs.max}）` : '关'}`
    + ` · 小部件 ${on.length} 项`;
}
