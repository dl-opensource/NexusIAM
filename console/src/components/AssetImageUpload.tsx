import { useEffect, useState } from 'react';
import { Button, Upload } from 'antd';
import { UploadOutlined } from '@ant-design/icons';
import { post } from '@/api/client';
import { toastError, toastSuccess } from '@/store/feedback';
import { Hint } from '@/components/ui';

/**
 * 图片资产的返回体。
 *
 * 只声明这里要用的字段：{@code width/height} 是后端 ImageProcessor 在上传时就解析好的真实像素，
 * 用其做比例判定的开销低于在前端重新解码。{@code url} 在对象存储下是有效期七天的预签名地址，
 * 只能用于预览，绝不能写入配置持久化——持久化保存的是资源 ID，渲染时再由后端换址。
 */
interface AssetVO {
  id?: number;
  url?: string;
  originalName?: string;
  width?: number;
  height?: number;
}

/** 一种图片的推荐尺寸与判定阈值；不合规只提示不拦截。 */
export interface ImageSpec {
  /** 推荐尺寸说明，直接显示在控件下方 */
  recommend: string;
  /** 宽/高比允许的区间；超出即提示，横版图填进竖栏会两头裁切 */
  minRatio?: number;
  maxRatio?: number;
  /** 短边下限，低于此值放大后不清晰 */
  minSide?: number;
  /** 要求正方形（favicon），允许的宽高差按比例判定 */
  square?: boolean;
  /** 是否允许 GIF；图标与 Logo 用静态图，背景与分栏图可以给动图 */
  allowGif?: boolean;
}

const ACCEPT_BASE = 'image/png,image/svg+xml,image/jpeg,image/webp';
const ACCEPT_GIF = `${ACCEPT_BASE},image/gif`;

/**
 * 各用途的尺寸建议。
 *
 * 数值来源是渲染端的约束盒（见 global.css 的 .nx-logo-box--*）：门户表单区 Logo 最高 36px、
 * 最宽 240px，控制台顶栏最高 30px、最宽 160px，分栏品牌栏最高 56px、最宽 320px。
 * 横版 Logo 在盒内先受**高度**限制（4:1 的图在门户档只渲染为 144×36），
 * 因此建议值按「显示高度 × 2（Retina 上每个显示像素对应两个物理像素）」给出，而不是按宽度上限。
 */
export const IMAGE_SPECS = {
  LOGO: {
    recommend: '建议高度不低于显示上限的 2 倍（4:1 横版取 288×72 起），最小 240×60；矢量 SVG 最佳',
    minRatio: 0.4,
    maxRatio: 8,
    minSide: 48,
  },
  FAVICON: {
    recommend: '建议 512×512 正方形 PNG，最小 64×64；浏览器会自动缩放',
    square: true,
    minSide: 64,
  },
  EMAIL_LOGO: {
    recommend: '建议 600×150 以内（邮件正文表格宽 600px），过宽会被邮件客户端缩小',
    minRatio: 1,
    maxRatio: 8,
    minSide: 48,
  },
  LOGIN_BACKGROUND: {
    recommend: '建议 1920×1080 以上的横版大图，短边不低于 800；渲染用 cover，竖图上下会被裁剪',
    minRatio: 1,
    maxRatio: 2.6,
    minSide: 800,
  },
  SPLIT_IMAGE: {
    recommend: '建议 1000×1400 左右的竖版图，铺满半屏；横版图在窄栏中会被裁剪两侧',
    minRatio: 0.3,
    maxRatio: 1.2,
    minSide: 600,
    allowGif: true,
  },
} satisfies Record<string, ImageSpec>;

/**
 * 尺寸不合规的提示文案。
 *
 * 判据全部使用自然像素，而不是显示尺寸：租户需要确认的是所上传图片自身的尺寸。
 * SVG 无法取得内在尺寸时（只有 viewBox、没有 width/height 属性）返回 undefined，不报错。
 */
function diagnose(size: { width: number; height: number } | undefined, spec: ImageSpec): string | undefined {
  if (!size || !size.width || !size.height) {
    return undefined;
  }
  const { width, height } = size;
  const ratio = width / height;
  const side = Math.min(width, height);
  const problems: string[] = [];
  if (spec.square && Math.abs(ratio - 1) > 0.02) {
    problems.push(`favicon 需要正方形，当前 ${ratio.toFixed(2)}:1`);
  }
  if (!spec.square && spec.maxRatio != null && ratio > spec.maxRatio) {
    problems.push(`图形过扁（${ratio.toFixed(1)}:1），显示时受宽度限制而高度过小`);
  }
  if (!spec.square && spec.minRatio != null && ratio < spec.minRatio) {
    problems.push(`图形过于方正或竖长（${ratio.toFixed(2)}:1），与用途不匹配`);
  }
  if (spec.minSide != null && side < spec.minSide) {
    problems.push(`短边只有 ${side}px，放大到显示尺寸会模糊`);
  }
  return problems.length ? `${problems.join('；')}。${spec.recommend}` : undefined;
}

export interface AssetImageUploadProps {
  /** 表单里保存的是资源 ID，不是 URL */
  value?: number | null;
  onChange?: (id: number | null) => void;
  /** 当前可预览的地址；由调用方从上传响应或后端预览接口拿，本组件不去反查 */
  url?: string;
  /** 后端资源用途，决定落库目录与变体生成 */
  purpose: string;
  canUpload: boolean;
  /** 上传成功后把资源 ID → URL 记下来，保存草稿之前预览就能显示新图 */
  onUploaded?: (id: number, url?: string) => void;
  spec: ImageSpec;
  /** 缩略图怎么摆：Logo 与图标要 contain（看到真实形状），背景与分栏图用 cover（看铺满效果） */
  objectFit?: 'contain' | 'cover';
  /** 清除按钮：品牌与登录页的背景/分栏图需要能改回纯色，Logo 也一并给了 */
  allowClear?: boolean;
}

/**
 * 全站统一的图片上传控件。
 *
 * 品牌配置页与登录页配置页共用这一个控件：缩略图的 objectFit、accept 是否含 GIF、
 * purpose 是 props 还是硬编码这几处若各写一份，改一处忘一处的风险很高。
 *
 * 除上传外还做两件事：把图片的真实像素尺寸回显出来，并按 {@link ImageSpec} 给出比例不合规的
 * 提示。只写「PNG / SVG / JPG / WebP，≤10MB」不给尺寸参照，租户只能靠反复上传试出
 * Logo 与背景图的正确比例。
 */
export function AssetImageUpload({
  value,
  onChange,
  url,
  purpose,
  canUpload,
  onUploaded,
  spec,
  objectFit = 'contain',
  allowClear = true,
}: AssetImageUploadProps) {
  const [busy, setBusy] = useState(false);
  const [size, setSize] = useState<{ width: number; height: number } | undefined>();

  // 换图之后旧尺寸必须作废，否则提示会说谎
  useEffect(() => {
    setSize(undefined);
  }, [url]);

  const upload = async (file: File) => {
    if (file.size > 10 * 1024 * 1024) {
      toastError('文件超过 10MB 上限');
      return;
    }
    setBusy(true);
    try {
      const body = new FormData();
      body.append('file', file);
      body.append('purpose', purpose);
      const asset = await post<AssetVO>('/api/v1/assets/upload', body);
      if (asset?.id == null) {
        toastError('上传失败：后端没有返回资源 ID');
        return;
      }
      if (asset.width && asset.height) {
        setSize({ width: asset.width, height: asset.height });
      }
      onUploaded?.(asset.id, asset.url);
      onChange?.(asset.id);
      toastSuccess(`已上传 ${asset.originalName ?? '图片'}，保存草稿后生效`);
    } catch {
      // 类型或大小不合规的原因由拦截器弹出
    } finally {
      setBusy(false);
    }
  };

  const warning = diagnose(size, spec);
  const caption = size?.width && size?.height
    ? `${size.width}×${size.height} · ${(size.width / size.height).toFixed(2)}:1`
    : undefined;

  return (
    <div style={{ display: 'flex', gap: 12, alignItems: 'flex-start' }}>
      <div
        style={{
          width: 104,
          height: 56,
          flexShrink: 0,
          border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
          background: 'var(--nx-fill)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          overflow: 'hidden',
        }}
      >
        {url ? (
          <img
            src={url}
            alt=""
            // onLoad 是已保存配置的兜底：回显时只有地址没有尺寸，浏览器解码完成后才能取得真实像素
            onLoad={(event) => {
              const img = event.currentTarget;
              if (img.naturalWidth && img.naturalHeight) {
                setSize({ width: img.naturalWidth, height: img.naturalHeight });
              }
            }}
            style={{ maxWidth: '100%', maxHeight: '100%', objectFit }}
          />
        ) : (
          <span className="nx-faint" style={{ fontSize: 12 }}>未设置</span>
        )}
      </div>
      <div style={{ minWidth: 0 }}>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          {canUpload ? (
            <Upload
              accept={spec.allowGif ? ACCEPT_GIF : ACCEPT_BASE}
              showUploadList={false}
              beforeUpload={(file) => {
                void upload(file);
                return false;
              }}
            >
              <Button size="small" icon={<UploadOutlined />} loading={busy}>
                {value ? '替换图片' : '上传图片'}
              </Button>
            </Upload>
          ) : (
            <Hint>没有 asset:write 权限，无法上传</Hint>
          )}
          {canUpload && value && allowClear ? (
            <Button size="small" type="text" onClick={() => onChange?.(null)}>
              清除
            </Button>
          ) : null}
        </div>
        <div style={{ marginTop: 4 }}>
          {warning ? (
            <span style={{ color: 'var(--nx-warn)', fontSize: 12 }}>{warning}</span>
          ) : (
            <Hint>
              {value ? `资源 ID ${value}` : 'PNG / SVG / JPG / WebP，≤10MB'}
              {caption ? ` · ${caption}` : ''}
              {url && !caption ? ' · 尺寸未知（SVG 未声明内在尺寸）' : ''}
            </Hint>
          )}
        </div>
        <div style={{ marginTop: 2 }}>
          <Hint>{spec.recommend}</Hint>
        </div>
      </div>
    </div>
  );
}
