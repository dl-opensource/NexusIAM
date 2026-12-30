import { useState } from 'react';
import { Checkbox } from 'antd';
import type { FooterLink } from '@/api/auth';
import { AgreementModal } from './AgreementModal';
import { isSafeLinkTarget } from './redirect';

/**
 * 协议链接列表的容错读取。
 *
 * 数据库里存的是一段 JSON 文本，后端解析后下发；管理员手填的 JSON 写坏时解析结果可能不是数组，
 * 对字符串调用 .map 会直接抛异常，登录页与注册页当场白屏。少两个链接不影响勾选与提交，
 * 所以不是数组就当成没有链接。
 */
export function agreementLinksOf(raw: unknown): FooterLink[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  return raw.filter((link): link is FooterLink => typeof link === 'object' && link !== null);
}

/**
 * 协议勾选框，登录页与注册页共用。
 *
 * 只负责渲染文案与链接：是否必须勾选、未勾选时如何拦截提交由调用方决定。
 * 两个页面的提交路径完全不同（一个是登录表单，一个是 antd Form），拦截逻辑不应写在这里。
 *
 * 链接地址一律经过 {@link isSafeLinkTarget}，不合规的地址降级为纯文本，
 * 以避免租户配置中的 javascript: 成为收集口令页面上的执行位。
 *
 * <p>链接渲染在 Checkbox <b>外部</b>，这不是排版偏好：antd 的 Checkbox 会把 children 包进
 * {@code <label>}，点击其中的链接时 label 的默认行为会同时勾选该框，
 * 用户仅查看协议即被置为「我已阅读并同意」。对同意勾选框而言这属于缺陷。</p>
 */
export function AgreementCheckbox({
  text,
  links,
  checked,
  onChange,
}: {
  text: string;
  links: unknown;
  checked: boolean;
  onChange: (checked: boolean) => void;
}) {
  const [preview, setPreview] = useState<FooterLink | null>(null);

  return (
    <span style={{ fontSize: 12, color: 'var(--nx-muted)' }}>
      <Checkbox checked={checked} onChange={(event) => onChange(event.target.checked)}>
        <span style={{ fontSize: 12, color: 'var(--nx-muted)' }}>{text}</span>
      </Checkbox>
      {agreementLinksOf(links).map((link, index) => (
        <AgreementLink key={`${link.text}-${index}`} link={link} onPreview={setPreview} />
      ))}
      {preview && preview.url ? (
        <AgreementModal
          open
          url={preview.url}
          title={preview.text || '协议'}
          onClose={() => setPreview(null)}
        />
      ) : null}
    </span>
  );
}

/**
 * 单条协议链接，按 {@link FooterLink#target} 分四档：
 *
 * <ul>
 *   <li>{@code mailto:} —— 交给浏览器原生处理，弹窗渲染邮件地址没有意义；</li>
 *   <li>{@code target === '_blank'} —— 管理员显式要求新标签页，例如指向一份 PDF，按该要求处理；</li>
 *   <li>其余通过 {@link isSafeLinkTarget} 的地址 —— <b>默认在沙箱弹窗内渲染</b>，
 *       管理员上传的是 HTML 文档，打开新标签页会使用户离开登录流程；</li>
 *   <li>未通过 {@link isSafeLinkTarget} —— 降级为纯文本。</li>
 * </ul>
 *
 * 除 {@code _blank} 之外的任何取值（包括 {@code _self}）都使用弹窗：登录页上的 {@code _self}
 * 意味着携带未完成的表单跳转离开，弹窗才能实现在当前页阅读。
 */
function AgreementLink({
  link,
  onPreview,
}: {
  link: FooterLink;
  onPreview: (link: FooterLink) => void;
}) {
  const style = { marginLeft: 6, fontSize: 12 };
  const url = link.url?.trim();
  if (!link.text) {
    return null;
  }
  if (!url || !isSafeLinkTarget(url)) {
    return <span style={style}>{link.text}</span>;
  }
  if (/^mailto:/i.test(url)) {
    return (
      <a href={url} style={style}>
        {link.text}
      </a>
    );
  }
  if (link.target === '_blank') {
    return (
      <a href={url} target="_blank" rel="noreferrer" style={style}>
        {link.text}
      </a>
    );
  }
  return (
    <a
      href={url}
      style={style}
      onClick={(event) => {
        // 拦截跳转并改为打开弹窗；href 仍保留，中键 / 右键「在新标签页打开」与键盘可达性都还在
        event.preventDefault();
        onPreview({ ...link, url });
      }}
    >
      {link.text}
    </a>
  );
}
