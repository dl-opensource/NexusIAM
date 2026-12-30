/**
 * 门户内部跳转地址的统一校验与拼接。
 *
 * redirect 会从 /login 一路带到 /register 再带回来，任何一环放行了站外地址，
 * 登录成功后就会把用户送到钓鱼站点；'//host' 与 '/\host' 都会被浏览器当成协议相对地址，
 * 所以第二个字符也要一起挡掉。三个门户页面共用同一份判断，规则才不会各写一遍再各自漂移。
 *
 * 校验之后一律拿归一化的结果去跳，不用原文：浏览器解析 URL 时会删掉<b>任意位置</b>的
 * TAB / LF / CR，'/<TAB>/evil.com' 第二个字符不是斜杠，看着是站内路径，
 * 浏览器却把它解析成 //evil.com。这几处都是整页硬跳转，真的会离开本站。
 */

/**
 * 浏览器解析 URL 时会删掉任意位置的 TAB / LF / CR，先删掉再校验，否则校验的是另一个地址。
 * 其余 C0 与 DEL 一并删掉属于收紧：它们出现在跳转目标里从来不是合法输入。
 * <b>空格刻意不删</b>——query 里的空格是合法值（OAuth 的 {@code scope=openid+profile}
 * 经 URLSearchParams 解码后就是空格），删掉它会把 scope 变成 openidprofile，
 * 交给 new URL 编码成 %20 才是对的。
 */
const URL_IGNORED = /[\x00-\x1f\x7f]/g;

/** 解析基准取固定值：这里只比较解析前后的 origin，用哪个基准都等价，规则因此不依赖 DOM。 */
const BASE = new URL('https://nexusiam.invalid');

/** 站内地址的形态：以 / 开头，且第二个字符不是 / 或 \——两者都会让浏览器进入协议相对地址。 */
function isInternalForm(value: string): boolean {
  return value.startsWith('/') && !/^[/\\]/.test(value.slice(1));
}

/**
 * 校验并归一化一条站内跳转地址；不是站内地址、或浏览器会把它解析到站外时返回 null。
 *
 * 返回值只取 pathname + search + hash，调用方必须用它而不是原文。
 */
function internalPath(raw: string | null | undefined): string | null {
  if (!raw) {
    return null;
  }
  const value = raw.replace(URL_IGNORED, '');
  if (!isInternalForm(value)) {
    return null;
  }
  let url: URL;
  try {
    url = new URL(value, BASE);
  } catch {
    return null;
  }
  if (url.origin !== BASE.origin) {
    return null;
  }
  const path = `${url.pathname}${url.search}${url.hash}`;
  // 点段折叠会把 /a/..//host 变成 //host：origin 仍是本站，但用其再跳转一次即离开本站
  return isInternalForm(path) ? path : null;
}

export function isSafeInternalPath(raw: string | null | undefined): raw is string {
  return internalPath(raw) !== null;
}

/** 登录成功后的落地地址（已归一化）；redirect 缺失或不安全时回到控制台首页。 */
export function safeRedirect(raw: string | null): string {
  return internalPath(raw) ?? '/dashboard';
}

/**
 * 把 redirect 追加到站内路径上，供登录页与注册页之间往返时不丢目标。
 *
 * 不安全的值直接丢弃而不是原样透传：用户注册完点「去登录」时若把站外地址带回去，
 * 登录成功后就会跳到那个地址，等于绕过了上面的校验。带过去的是归一化后的值，
 * 控制字符不会在两个页面之间往返一趟之后变成另一个地址。
 */
export function withRedirect(path: string, redirect: string | null | undefined): string {
  const target = internalPath(redirect);
  if (target === null) {
    return path;
  }
  const joiner = path.includes('?') ? '&' : '?';
  return `${path}${joiner}redirect=${encodeURIComponent(target)}`;
}

/**
 * 控制台入口（{@code /}）上 {@code ?redirect=} 的解析结果：一条需要<b>整页跳转</b>的站内地址，
 * 或 {@code null}（没有可用目标，调用方应退回控制台首页）。
 *
 * <p><b>为什么要解两层。</b>后端 {@code SpaAuthenticationEntryPoint} 把原始授权请求拼成
 * {@code <login-url>?redirect=/oauth2/authorize%3F…}。当 {@code FRONTEND_LOGIN_URL} 被配成控制台基址
 * 而不是 {@code /login} 时，浏览器先落到 SPA 首页，首页的登录守卫又把「首页 + 它那串 query」
 * 整个包成一个新 redirect，于是地址变成 {@code /login?redirect=%2F%3Fredirect%3D%2Foauth2…}。
 * 登录后拿到的目标是一条指向首页的 redirect，而首页过去的唯一出口就是 {@code /dashboard}，
 * 授权请求就这么被静默丢掉：用户登录成功却进了控制台，没回到发起登录的应用。</p>
 *
 * <p>循环上限三道，越界一律返回 {@code null}：{@code ?redirect=/} 这种自指地址如果不封顶，
 * 就是一个每帧重新加载自己的死循环。</p>
 */
export function entryRedirect(raw: string | null | undefined): string | null {
  let target = internalPath(raw);
  for (let depth = 0; depth < 3; depth += 1) {
    if (target === null) {
      return null;
    }
    const nested = rootRedirectOf(target);
    if (nested !== null) {
      target = nested;
      continue;
    }
    // 路径就是首页本身：没有比它更深的目标了，交给调用方退回控制台
    return target.split('?')[0] === '/' ? null : target;
  }
  return null;
}

/**
 * 取一条「首页自己带着 redirect」地址里的内层目标；不是这种形态时返回 null。
 *
 * 只接受路径为 {@code /} 的地址：{@code /users?redirect=/x} 里的 redirect 是那条页面自己的
 * 业务参数（登录页与注册页之间用它往返），不能被入口路由当成跳转指令执行。
 */
function rootRedirectOf(target: string): string | null {
  const question = target.indexOf('?');
  if (question < 0 || (target.slice(0, question) || '/') !== '/') {
    return null;
  }
  return internalPath(new URLSearchParams(target.slice(question + 1)).get('redirect'));
}

/**
 * 页脚链接与协议链接的地址校验。
 *
 * 这两处的地址都是租户在控制台里手填的自由文本，而 href 是执行位：javascript: 与 data:
 * 会在收集口令的门户页面里跑脚本。只放行站内相对路径、http(s) 与 mailto，
 * 其余一律当纯文本渲染，不给它成为链接的机会。
 *
 * 同样先删掉浏览器会忽略的控制字符再判断，否则判的是原文而不是浏览器真正要打开的那个地址。
 */
export function isSafeLinkTarget(raw: string | null | undefined): boolean {
  if (!raw) {
    return false;
  }
  const value = raw.replace(URL_IGNORED, '').trim();
  if (!value) {
    return false;
  }
  if (value.startsWith('/')) {
    return isSafeInternalPath(value);
  }
  return /^(https:|http:|mailto:)/i.test(value);
}