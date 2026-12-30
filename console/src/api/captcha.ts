import { get } from './client';

/** com.nexusiam.captcha.CaptchaView */
export interface CaptchaView {
  /** 一次性票据。提交登录/注册时与答案一起回传，核销一次即失效 */
  captchaToken?: string;
  /** 内联 PNG，形如 data:image/png;base64,...，可直接放进 <img src> */
  image?: string;
  /** 票据有效期（秒） */
  expiresInSeconds?: number;
  /** 挑战形态，当前恒为 ARITHMETIC */
  mode?: string;
  width?: number;
  height?: number;
}

/**
 * 图形验证码客户端。
 *
 * 后端只有「取图」一个端点，刻意没有匿名校验接口：答案是随登录/注册请求一起提交、
 * 在服务端核销的，单独开一个校验端点等于免费告诉脚本「这个答案对不对」。
 * 因此「换一张」在这里就是再取一次图。
 *
 * silent 是必须的：取图失败时门户会在输入框位置就地给出原因与重试入口，
 * 再叠一个全局 toast 只会让同一个故障说两遍。
 */
export const captchaApi = {
  image: () => get<CaptchaView>('/api/v1/captcha/image', undefined, { silent: true }),
};
