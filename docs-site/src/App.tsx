/** NexusIAM 品牌标记，与 favicon 同一形态。 */
function BrandMark() {
  return (
    <svg className="brand-mark" width="22" height="22" viewBox="0 0 16 16" aria-hidden="true">
      <rect width="16" height="16" fill="currentColor" />
      <text x="8" y="12" fontSize="11" fontFamily="monospace" fill="#ffffff" textAnchor="middle">
        N
      </text>
    </svg>
  );
}

/** 文档站骨架。内容层尚未提供，保留可构建、可部署的站点结构。 */
export default function App() {
  return (
    <div className="shell">
      <header className="header">
        <span className="brand">
          <BrandMark />
          <span className="brand-name">NexusIAM</span>
        </span>
        <span className="brand-tag">统一身份与访问管理</span>
      </header>

      <main className="placeholder">
        <h1 className="placeholder-title">文档待生成</h1>
        <p className="placeholder-text">
          产品手册、部署说明、应用接入与运维文档尚未发布。
        </p>
        <p className="placeholder-text">
          接入与运维支持请联系{' '}
          <a href="mailto:opensource@devloom.cn">opensource@devloom.cn</a>。
        </p>
      </main>
    </div>
  );
}