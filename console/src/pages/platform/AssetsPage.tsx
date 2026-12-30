import { useState } from 'react';
import { Button, Input, Upload } from 'antd';
import { UploadOutlined } from '@ant-design/icons';
import { get, post } from '@/api/client';
import { CrudPage, type CrudConfig } from '@/components/CrudPage';
import { StatusTag, TagList } from '@/components/ui';
import { toastError, toastSuccess } from '@/store/feedback';

interface AssetRow {
  id: number;
  tenantId?: number;
  assetKey?: string;
  originalName?: string;
  storageType?: string;
  url?: string;
  contentType?: string;
  sizeBytes?: number;
  width?: number;
  height?: number;
  checksum?: string;
  purpose?: string;
  /** Logo 类图片自动裁剪出的多尺寸变体：[{name,width,height,objectKey,url,...}] */
  variants?: Record<string, unknown>[];
  publicRead?: number;
  uploadedBy?: string;
  createdAt?: string;
}

interface PresignResult {
  url?: string;
  expireSeconds?: string;
}

const ACCEPT = '.png,.svg,.jpg,.jpeg,.webp,.gif,.pdf,.csv,.json';

function isImage(contentType?: string): boolean {
  return typeof contentType === 'string' && contentType.startsWith('image/');
}

/** 本地存储返回的是 /api/v1/assets/raw/... 相对路径，复制到别处用要补成绝对地址 */
function absoluteUrl(url?: string | null): string | null {
  if (url == null || url === '') {
    return null;
  }
  if (url.startsWith('http://') || url.startsWith('https://')) {
    return url;
  }
  return `${window.location.origin}${url.startsWith('/') ? '' : '/'}${url}`;
}

function humanSize(bytes?: number | null): string {
  if (bytes == null || bytes <= 0) {
    return '-';
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

async function copyText(text: string | null, successText = '链接已复制') {
  if (text == null) {
    toastError('该资产没有可访问的链接');
    return;
  }
  if (typeof navigator.clipboard === 'undefined') {
    toastError('当前浏览器不支持剪贴板写入，请手动复制链接');
    return;
  }
  await navigator.clipboard.writeText(text);
  toastSuccess(successText);
}

/**
 * 文件资产：Logo、favicon、邮件图片等品牌素材与导出文件。
 *
 * 后端没有更新端点（文件不可变，要改就重传），所以不配 fields，CrudPage 只承载列表、
 * 筛选、详情与删除；上传走 antd Upload 的 customRequest 打到 http 实例，
 * 用 action 直传会绕过响应拦截器，拿不到已拆包的 AssetVO 也弹不出后端的类型校验错误。
 */
export default function AssetsPage() {
  const [purpose, setPurpose] = useState('');

  const config: CrudConfig<AssetRow> = {
    title: '文件资产',
    description: '品牌 Logo、favicon 与导出文件等资产；支持 PNG/SVG/JPG/WebP/GIF/PDF/CSV/JSON，单个不超过 10MB',
    api: '/api/v1/assets',
    permission: { delete: 'asset:delete' },
    columns: [
      {
        title: '预览',
        dataIndex: 'url',
        width: 72,
        render: (value, record) =>
          isImage(record.contentType) && typeof value === 'string' && value !== '' ? (
            <img
              src={value}
              alt={record.originalName ?? ''}
              style={{ width: 40, height: 40, objectFit: 'contain', border: 'var(--nx-line-width, 1px) solid var(--nx-line)' }}
            />
          ) : (
            <span className="nx-faint">-</span>
          ),
      },
      { title: '原始文件名', dataIndex: 'originalName', width: 220 },
      { title: '资产键', dataIndex: 'assetKey', width: 200, mono: true },
      { title: '用途', dataIndex: 'purpose', width: 110 },
      {
        // 存储类型可在「平台设置 → 对象存储」运行时切换，历史文件仍留在原后端，必须逐行可见
        title: '存储位置',
        dataIndex: 'storageType',
        width: 110,
        render: (value) => (
          <StatusTag
            value={typeof value === 'string' && value !== '' ? value : null}
            map={{ LOCAL: { text: '本地磁盘' }, S3: { text: '对象存储' } }}
          />
        ),
      },
      { title: '内容类型', dataIndex: 'contentType', width: 140, mono: true },
      {
        title: '大小',
        dataIndex: 'sizeBytes',
        width: 100,
        render: (value) => humanSize(typeof value === 'number' ? value : null),
      },
      {
        title: '尺寸',
        dataIndex: 'width',
        width: 110,
        render: (value, record) =>
          value != null && record.height != null ? `${String(value)} × ${record.height}` : '-',
      },
      {
        title: '公开可读',
        dataIndex: 'publicRead',
        width: 90,
        render: (value) => (Number(value) === 1 ? '是' : '否'),
      },
      { title: '上传人', dataIndex: 'uploadedBy', width: 130 },
      { title: '上传时间', dataIndex: 'createdAt', width: 170, time: true },
    ],
    filters: [{ name: 'purpose', label: '用途', width: 150 }],
    actions: [
      {
        key: 'copy',
        label: '复制链接',
        run: (record) => copyText(absoluteUrl(record.url)),
      },
      {
        key: 'presign',
        label: '临时链接',
        run: async (record) => {
          const result = await get<PresignResult>(`/api/v1/assets/${record.id}/presign`);
          await copyText(
            absoluteUrl(result?.url ?? null),
            `临时链接已复制，${result?.expireSeconds ?? '600'} 秒内有效`,
          );
        },
      },
    ],
    toolbarExtra: (context) =>
      context.hasPermission('asset:write') ? (
        <>
          <Input
            allowClear
            placeholder="上传用途，如 logo"
            style={{ width: 170 }}
            value={purpose}
            onChange={(event) => setPurpose(event.target.value)}
          />
          <Upload
            accept={ACCEPT}
            showUploadList={false}
            customRequest={async ({ file, onSuccess, onError }) => {
              const picked = file as File;
              const body = new FormData();
              body.append('file', picked);
              const trimmed = purpose.trim();
              if (trimmed !== '') {
                body.append('purpose', trimmed);
              }
              try {
                const result = await post<AssetRow>('/api/v1/assets/upload', body);
                toastSuccess(`已上传 ${result?.originalName ?? picked.name}`);
                onSuccess?.(result);
                context.reload();
              } catch (error) {
                onError?.(error instanceof Error ? error : new Error('上传失败'));
              }
            }}
          >
            <Button type="primary" icon={<UploadOutlined />}>
              上传文件
            </Button>
          </Upload>
        </>
      ) : null,
    detailExtra: (record) => [
      { label: '资产 ID', value: record.id },
      { label: '所属租户 ID', value: record.tenantId },
      { label: '存储类型', value: record.storageType },
      { label: 'SHA-256', value: record.checksum },
      { label: '访问链接', value: absoluteUrl(record.url) },
      {
        label: '尺寸变体',
        value: <TagList values={(record.variants ?? []).map((variant) => String(variant.name ?? '-'))} />,
      },
      {
        label: '原图预览',
        value:
          isImage(record.contentType) && record.url ? (
            <img
              src={record.url}
              alt={record.originalName ?? ''}
              style={{ maxWidth: 240, maxHeight: 140, border: 'var(--nx-line-width, 1px) solid var(--nx-line)' }}
            />
          ) : null,
      },
    ],
  };

  return <CrudPage<AssetRow> {...config} />;
}
