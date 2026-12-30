import { http } from '@/api/client';
import { toastError } from '@/store/feedback';

interface BlobErrorBody {
  message?: string;
}

/**
 * 走鉴权下载文件（用户 CSV 导出、审计 CSV 导出、策略包导出）。
 *
 * 不能用 <a href> 直链：那会在会话失效时把用户带到一份 401 JSON 的下载里。
 * 这里显式用 blob 接收，若响应为 JSON 则表示后端返回了错误信封，解析出来提示用户，
 * 而不是把错误内容存成一个文件。
 */
export async function downloadFile(url: string, params: object | undefined, fallbackName: string) {
  const response = await http.get<Blob>(url, { params, responseType: 'blob' });
  await save(response.data, response.headers, fallbackName);
}

/**
 * 同上，但用 POST。
 *
 * 导出端点用 POST 而不是 GET，是因为导出内容本身敏感（审查报告的明细就是一份「谁持有什么权限」
 * 的完整名单），活动编码与操作人一旦进了查询串就会落在网关访问日志、代理日志与浏览器里。
 * POST 不改变「返回文件流」这一点，所以落盘逻辑与 {@link downloadFile} 完全共用。
 */
export async function downloadPostFile(url: string, body: unknown, fallbackName: string) {
  const response = await http.post<Blob>(url, body, { responseType: 'blob' });
  await save(response.data, response.headers, fallbackName);
}

/** 统一落盘：先识别 JSON 错误信封，再触发浏览器下载。 */
async function save(blob: Blob, headers: Record<string, unknown>, fallbackName: string) {
  if (blob.type.includes('application/json')) {
    // 拦截器已经不处理这一条：它看到 blob 就当二进制走了，这里必须自己拆信封
    let message = '';
    try {
      message = (JSON.parse(await blob.text()) as BlobErrorBody).message ?? '';
    } catch {
      message = '';
    }
    toastError(message || '导出失败');
    return;
  }

  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = objectUrl;
  anchor.download = fileNameOf(headers['content-disposition']) ?? fallbackName;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(objectUrl);
}

/** 从 Content-Disposition 中取文件名，取不到时使用调用方的兜底名。 */
function fileNameOf(header: unknown): string | null {
  if (typeof header !== 'string' || header === '') {
    return null;
  }
  const utf8 = /filename\*=UTF-8''([^;]+)/i.exec(header);
  if (utf8) {
    return decodeURIComponent(utf8[1].trim().replace(/^"|"$/g, ''));
  }
  const plain = /filename="?([^";]+)"?/i.exec(header);
  return plain ? plain[1].trim() : null;
}
