import { Modal } from 'antd';
import { isSafeLinkTarget } from './redirect';

/**
 * 在无脚本沙箱 iframe 里渲染管理员配置的协议 HTML。
 *
 * <p>{@code sandbox=""} 一个 token 都不给：文档拿到的是一个不透明源，脚本、表单提交、弹窗、
 * 顶层导航全部禁掉。管理员在登录页配置（协议链接）里填的是任意外部地址，而承载它的正是收集口令的登录页 ——
 * 少了这一层，一句第三方文档就能在这个页面上执行脚本。</p>
 *
 * <p>底部常驻「在新标签页打开」，理由必须写在这儿：跨域文档被对方的 {@code X-Frame-Options}
 * 或 {@code frame-ancestors} 挡掉时，浏览器<b>仍</b>触发 iframe 的 onLoad，前端无法可靠区分
 * 「渲染成功」与「一片空白」。所以不做加载探测，直接给逃生口，并把可能的原因写在旁边。</p>
 */
export function AgreementModal({
  open,
  url,
  title,
  onClose,
}: {
  open: boolean;
  url: string;
  title: string;
  onClose: () => void;
}) {
  // 调用方已经过了一遍 isSafeLinkTarget，这里再挡一次：本组件是独立导出的，
  // 下一个调用方不一定知道那条前置约束，而这里的地址是要进 src 的。
  if (!isSafeLinkTarget(url)) {
    return null;
  }
  return (
    <Modal open={open} title={title} footer={null} width={760} onCancel={onClose} destroyOnHidden>
      <iframe
        src={url}
        sandbox=""
        referrerPolicy="no-referrer"
        title={title}
        style={{
          width: '100%',
          height: '60vh',
          border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
          background: 'var(--nx-bg)',
        }}
      />
      <div
        style={{
          marginTop: 10,
          display: 'flex',
          gap: 12,
          alignItems: 'center',
          justifyContent: 'space-between',
        }}
      >
        <span style={{ fontSize: 12, color: 'var(--nx-muted)' }}>
          内容一片空白？对方站点可能禁止被内嵌，请点右侧在新标签页阅读。
        </span>
        <a href={url} target="_blank" rel="noreferrer" style={{ fontSize: 12, flexShrink: 0 }}>
          在新标签页打开
        </a>
      </div>
    </Modal>
  );
}
