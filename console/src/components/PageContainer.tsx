import type { ReactNode } from 'react';
import { Typography } from 'antd';

interface PageContainerProps {
  title: string;
  description?: ReactNode;
  /** 右上角操作区 */
  extra?: ReactNode;
  children: ReactNode;
}

/**
 * 页面外壳：标题 + 说明 + 操作区 + 内容。
 *
 * 刻意不用 Card —— 全站风格是黑白极简，页面级容器只用一条下边框分隔标题区，
 * 需要在页面内再分块时用 SectionPanel（见 components/ui.tsx）。
 *
 * 内边距写在 .nx-page 上而不是行内：窄屏要收这个值（见 global.css 的 @media），
 * 行内样式的优先级又盖不住。
 */
export function PageContainer({ title, description, extra, children }: PageContainerProps) {
  return (
    <div className="nx-page">
      <div
        style={{
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 16,
          rowGap: 10,
          paddingBottom: 14,
          marginBottom: 18,
          borderBottom: 'var(--nx-line-width, 1px) solid var(--nx-line)',
        }}
      >
        {/*
          flexBasis 给标题一个换行阈值：窄到放不下「标题 + 操作」时让操作整行下沉，
          而不是把标题挤成两行、把按钮压到只剩图标宽。marginLeft:auto 让它下沉后仍靠右。
        */}
        <div style={{ minWidth: 0, flex: '1 1 280px' }}>
          {/*
            页面标题是 h1：整个控制台此前一个一级标题都没有，读屏按标题层级跳转时落不到页名上。
            lineHeight 显式固定为 antd 为 h4 计算的档位（fontSize 14 → (20+8)/20 = 1.4），
            换标签不改观感 —— h1 默认行高是 1.21，不固定标题区行高会矮 3px。
          */}
          <Typography.Title level={1} style={{ margin: 0, fontSize: 18, fontWeight: 600, lineHeight: 1.4 }}>
            {title}
          </Typography.Title>
          {description ? (
            <div style={{ marginTop: 4, color: 'var(--nx-muted)', fontSize: 13 }}>{description}</div>
          ) : null}
        </div>
        {extra ? <div style={{ flexShrink: 0, marginLeft: 'auto', display: 'flex', gap: 8 }}>{extra}</div> : null}
      </div>
      {children}
    </div>
  );
}
