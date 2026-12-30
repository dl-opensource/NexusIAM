import { useEffect, useRef, useState } from 'react';
import { Alert, Button, Input, Spin } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import { captchaApi, type CaptchaView } from '@/api/captcha';

type Translate = (key: string, fallback?: string) => string;

/** 提交登录/注册时要一并回传的答案：票据与用户填写的结果成对出现，缺任一项后端都不接受 */
export interface CaptchaAnswer {
  captchaToken?: string;
  captchaCode?: string;
}

export interface CaptchaFieldProps {
  /**
   * 是否需要人机校验。只采用后端计算出的那一个布尔量
   * （login-options 的 captchaEnabled / register-options 的 captcha），
   * 它已经把运维总闸 nexusiam.captcha.enabled 与租户开关取过交集。
   */
  enabled: boolean;
  /**
   * 自增即换一张图。
   *
   * 票据是一次性的：提交之后无论答对答错都已被核销，所以父组件在拿到
   * {@code ErrorCode.CAPTCHA_FAILED} 时必须 bump 这个值，否则用户会拿着同一张
   * 作废的图反复重试，每次都是同一个错误。
   */
  refreshSignal: number;
  disabled?: boolean;
  t: Translate;
  onChange: (answer: CaptchaAnswer) => void;
}

/** 默认尺寸与 CaptchaProperties 的 width/height 一致，取图未回来时先占住位置，避免布局跳动 */
const FALLBACK_WIDTH = 120;
const FALLBACK_HEIGHT = 40;

/** 后端给的是 data:image/png;base64,...；其余 scheme 一律不画，匿名页面上不给自己留执行位 */
function inlineImageOf(view: CaptchaView | null): string | null {
  const image = view?.image?.trim();
  return image && image.startsWith('data:image/') ? image : null;
}

function text(exception: unknown, fallback: string): string {
  return exception instanceof Error && exception.message ? exception.message : fallback;
}

/**
 * 图形验证码输入框 + 图片，登录页与注册页共用。
 *
 * 组件自身持有票据：图片、答案、加载与失败状态是一组，票据一旦更换，答案必须同时清空。
 * 拆到父组件中需靠约定同步两者，遗漏任一项即产生填写后仍无法通过的输入框。
 * 父组件只需保存 {@link CaptchaAnswer} 并在提交失败码为 2016 时 bump refreshSignal。
 *
 * 刻意不做定时自动刷新：票据有效期是 300 秒，远长于多数用户填完表单的时间，
 * 而定时器到期换图会清除用户已输入的答案。票据到期后不做处理：
 * 提交时后端返回 2016，父组件换图，用户重填一次，行为可预期。
 *
 * 取图失败是硬失败，不能表现为不存在该项：后端此时仍会校验，
 * 渲染一个无法提交的表单比明确显示「验证码加载失败」并提供重试入口更差。
 */
export function CaptchaField({ enabled, refreshSignal, disabled, t, onChange }: CaptchaFieldProps) {
  const [view, setView] = useState<CaptchaView | null>(null);
  const [code, setCode] = useState('');
  const [loading, setLoading] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  /*
   * 两个回调都通过 ref：取图副作用只应依赖 enabled / refreshSignal / attempt。
   * 把 onChange 或 t 直接写进依赖时，父组件每次渲染更换内联箭头函数即会多取一张图，
   * 而每取一张图都会作废上一张的票据；切换语言同理，用户不应因切换语言而需重填答案。
   */
  const callbacks = useRef({ onChange, t });
  useEffect(() => {
    callbacks.current = { onChange, t };
  }, [onChange, t]);

  useEffect(() => {
    if (!enabled) {
      callbacks.current.onChange({});
      return undefined;
    }
    let alive = true;
    setLoading(true);
    setFailure(null);
    // 先作废上一份答案：组件重新挂载（从「找回密码」返回、切换登录方式）时父组件
    // 仍持有已核销的票据，新图返回前若提交按钮仍可点击，用户会持作废票据登录
    callbacks.current.onChange({});
    captchaApi
      .image()
      .then((next) => {
        if (!alive) {
          return;
        }
        setView(next);
        // 取得新票据后旧答案必然不匹配，一并清除；上报空答案，父组件据此禁用提交
        setCode('');
        callbacks.current.onChange({ captchaToken: next.captchaToken, captchaCode: '' });
      })
      .catch((exception) => {
        if (!alive) {
          return;
        }
        setView(null);
        setCode('');
        setFailure(text(exception, callbacks.current.t('login.captcha.unavailable', '验证码加载失败')));
        callbacks.current.onChange({});
      })
      .finally(() => {
        if (alive) {
          setLoading(false);
        }
      });
    return () => {
      alive = false;
    };
  }, [enabled, refreshSignal, attempt]);

  if (!enabled) {
    return null;
  }

  const image = inlineImageOf(view);
  const width = view?.width ?? FALLBACK_WIDTH;
  const height = view?.height ?? FALLBACK_HEIGHT;
  const refresh = () => setAttempt((value) => value + 1);

  return (
    <div>
      <div style={{ display: 'flex', gap: 8, alignItems: 'stretch' }}>
        <Input
          size="large"
          value={code}
          maxLength={8}
          autoComplete="off"
          // 答案恒为非负整数（CaptchaService 出题时减数不大于被减数），移动端直接给数字键盘
          inputMode="numeric"
          aria-label={t('login.captcha.placeholder', '图中算式的结果')}
          className="nx-mono"
          disabled={disabled || image === null}
          placeholder={t('login.captcha.placeholder', '图中算式的结果')}
          style={{ flex: 1 }}
          onChange={(event) => {
            const value = event.target.value;
            setCode(value);
            onChange({ captchaToken: view?.captchaToken, captchaCode: value });
          }}
        />
        <button
          type="button"
          onClick={refresh}
          disabled={disabled || loading}
          title={t('login.captcha.refresh', '换一张')}
          aria-label={t('login.captcha.refresh', '换一张')}
          style={{
            width,
            height,
            flex: 'none',
            padding: 0,
            overflow: 'hidden',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
            background: 'var(--nx-fill)',
            cursor: disabled || loading ? 'not-allowed' : 'pointer',
          }}
        >
          {loading ? (
            <Spin size="small" />
          ) : image ? (
            <img
              src={image}
              alt={t('login.captcha.image', '人机校验图片')}
              width={width}
              height={height}
              style={{ display: 'block', objectFit: 'contain' }}
            />
          ) : (
            <ReloadOutlined style={{ color: 'var(--nx-faint)' }} />
          )}
        </button>
      </div>

      {failure ? (
        <Alert
          style={{ marginTop: 8 }}
          type="error"
          showIcon
          title={failure}
          description={t('login.captcha.retryHint', '人机校验暂时不可用，点击重试；仍失败请联系管理员')}
          action={
            <Button size="small" type="link" onClick={refresh}>
              {t('common.retry', '重试')}
            </Button>
          }
        />
      ) : (
        <div style={{ marginTop: 4, textAlign: 'right' }}>
          <Button
            type="link"
            size="small"
            disabled={disabled || loading}
            style={{ padding: 0, height: 'auto', fontSize: 12 }}
            onClick={refresh}
          >
            {t('login.captcha.refresh', '换一张')}
          </Button>
        </div>
      )}
    </div>
  );
}
