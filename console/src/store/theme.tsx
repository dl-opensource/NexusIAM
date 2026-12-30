import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { useBrand } from '@/store/brand';
import { presetForcedMode, presetOf, type PresetId } from '@/theme/presets';
import { presetModeOf, themeModeOf, type ThemeMode } from '@/theme/tokens';

const STORAGE_KEY = 'nexusiam.theme';

interface ThemeValue {
  mode: ThemeMode;
  setMode: (mode: ThemeMode) => void;
  toggle: () => void;
  /**
   * 放弃手动选择，回到「跟随品牌的 colorScheme」。
   *
   * 缺少该入口时，用户点击过一次切换即被永久固定在其选择的档位：
   * 此后租户把配色方案从 LIGHT 改成 DARK，该用户仍看到亮色，且无法得知原因。
   */
  follow: () => void;
  /** 用户是否显式选择过；未选择时跟随品牌 colorScheme，租户配置 DARK 即为暗色 */
  userPicked: boolean;
  /** 品牌自身决定的档位，供「跟随品牌」项显示当前将生效的值 */
  brandMode: ThemeMode;
  /** 当前生效的内置预设 code，来自租户品牌配置。 */
  preset: PresetId;
  /**
   * 明暗档是否由预设锁定。
   *
   * <p>14 套内置预设各自固定算法与组件级底色（13 套浅底，暗色与霓虹暗色为深底）。
   * 选用其中任一套后顶栏的明暗切换不再生效，仅 mono 基线跟随品牌与用户选择。
   * 入口须说明该锁定并指向品牌配置，避免切换无响应被判定为缺陷。</p>
   */
  presetForcesMode: boolean;
}

const ThemeContext = createContext<ThemeValue | null>(null);

/**
 * 明暗模式。
 *
 * <p>观感（圆角、阴影、描边、中性色、动效、质感）由**租户品牌配置里的内置预设**决定，
 * 见 theme/presets.ts 与 theme/tokens.ts；这里只管明暗这一项本机偏好。
 * 预设维度完全并入品牌配置，不存在操作员本机预设：localStorage 的 nexusiam.skin 键与其入口均已移除。
 * 独立的本机预设会使租户在品牌页选择的预设与操作员界面各自生效，预览与真实门户不一致。</p>
 *
 * <p>用户显式切换明暗后以该选择为准（写入 localStorage），品牌的后续改动不再覆盖它；
 * 只存「是否选择过 + 选择了什么」，不存生效值，因此租户从 DARK 改回 LIGHT 时
 * 未选择过的用户随之回到亮色，不会被一次访问留下的旧值固定在暗色。</p>
 *
 * <p>对外暴露的 mode 已是**生效值**（预设锁档时以预设为准），控制台与真实门户均使用它，
 * 无需各自再判定一次。品牌配置页的两处预览例外：它们展示租户配置的默认外观，
 * 因此自行按 {@code presetModeOf(preset, themeModeOf(brand.colorScheme))} 计算，不引入本机偏好。</p>
 *
 * <p>必须放在 BrandProvider 内部。</p>
 */
export function ThemeProvider({ children }: { children: ReactNode }) {
  const { brand } = useBrand();
  const [picked, setPicked] = useState<ThemeMode | null>(() => readStored());

  const preset = presetOf(brand.themePreset);
  const brandMode = themeModeOf(brand.colorScheme);
  const mode = presetModeOf(preset, picked ?? brandMode);

  const setMode = useCallback((next: ThemeMode) => {
    setPicked(next);
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // 隐私模式下 localStorage 会抛异常，切换仅在本次会话内生效
    }
  }, []);

  const toggle = useCallback(() => {
    setMode(mode === 'dark' ? 'light' : 'dark');
  }, [mode, setMode]);

  const follow = useCallback(() => {
    setPicked(null);
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {
      // 同上：无法写入时至少在本次会话内回到跟随品牌
    }
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = mode;
  }, [mode]);

  /*
   * 质感层通过该属性生效（见 theme/presets.css）。写在 documentElement 而不是包一层 div：
   * Modal / Drawer / Dropdown 的浮层挂在 body 下的 portal 中，子树内的属性无法作用于它们，
   * 毛玻璃弹窗与霓虹描边下拉会在浮层上失效。
   */
  useEffect(() => {
    const root = document.documentElement;
    root.dataset.preset = preset;
    return () => {
      delete root.dataset.preset;
    };
  }, [preset]);

  const value = useMemo<ThemeValue>(
    () => ({
      mode,
      setMode,
      toggle,
      follow,
      userPicked: picked != null,
      brandMode,
      preset,
      presetForcesMode: presetForcedMode(preset) !== undefined,
    }),
    [mode, setMode, toggle, follow, picked, brandMode, preset],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useThemeMode(): ThemeValue {
  const context = useContext(ThemeContext);
  if (!context) {
    throw new Error('useThemeMode 必须在 ThemeProvider 内部使用');
  }
  return context;
}

function readStored(): ThemeMode | null {
  try {
    const value = localStorage.getItem(STORAGE_KEY);
    return value === 'dark' || value === 'light' ? value : null;
  } catch {
    return null;
  }
}