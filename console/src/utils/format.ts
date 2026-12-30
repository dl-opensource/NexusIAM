/**
 * 后端时间字段的统一格式化。
 *
 * Jackson 对 LocalDateTime 的输出形态取决于序列化配置，可能是 ISO 的 "2026-09-14T12:34:56"，
 * 也可能是 date-format 指定的 "2026-09-14 12:34:56"。后者在 new Date() 下并非所有浏览器都能解析，
 * 因此一律先把空格换成 T 再解析；解析不出来就原样返回，绝不显示 "Invalid Date"。
 */

const DATE_TIME_PATTERN = /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2})?/;

function pad(value: number): string {
  return value < 10 ? `0${value}` : String(value);
}

function render(date: Date, withTime: boolean): string {
  const day = `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
  if (!withTime) {
    return day;
  }
  return `${day} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function parse(value: string | number): Date | null {
  if (typeof value === 'number') {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date;
  }
  const text = value.trim();
  if (!text) {
    return null;
  }
  const normalized = DATE_TIME_PATTERN.test(text) ? text.replace(' ', 'T') : text;
  const date = new Date(normalized);
  return Number.isNaN(date.getTime()) ? null : date;
}

/** yyyy-MM-dd HH:mm:ss；空值返回 '-'，无法解析时返回原始字符串。 */
export function formatTime(value?: string | number | null): string {
  if (value == null || value === '') {
    return '-';
  }
  const date = parse(value);
  return date ? render(date, true) : String(value);
}

/** yyyy-MM-dd。 */
export function formatDay(value?: string | number | null): string {
  if (value == null || value === '') {
    return '-';
  }
  const date = parse(value);
  return date ? render(date, false) : String(value);
}

/**
 * 字节数的可读形式：B / KB / MB / GB / TB，按 1024 进制（与后端 `humanBytes` 同口径）。
 *
 * <p>0 与负值输出 {@code 0 B} 而不是破折号：调用方里既有「文件大小」（0 表示异常）
 * 也有「配额用量」（0 表示还没用），格式化本身不该替它们判断哪个更合理。
 * 整数值不补小数位（512 MB 而不是 512.0 MB），只有真的带小数时才显示一位。</p>
 */
export function formatBytes(bytes?: number | null): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes <= 0) {
    return '0 B';
  }
  const unit = (value: number, suffix: string) => `${value.toFixed(1).replace(/\.0$/, '')} ${suffix}`;
  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  if (bytes < 1024 ** 2) {
    return unit(bytes / 1024, 'KB');
  }
  if (bytes < 1024 ** 3) {
    return unit(bytes / 1024 ** 2, 'MB');
  }
  if (bytes < 1024 ** 4) {
    return unit(bytes / 1024 ** 3, 'GB');
  }
  return unit(bytes / 1024 ** 4, 'TB');
}

/** "3 分钟前" 这类相对时间，用于列表里的最近访问时间。 */
export function relativeTime(value?: string | number | null): string {
  if (value == null || value === '') {
    return '-';
  }
  const date = parse(value);
  if (!date) {
    return String(value);
  }
  const diff = Date.now() - date.getTime();
  if (diff < 0) {
    return formatTime(value);
  }
  const minutes = Math.floor(diff / 60_000);
  if (minutes < 1) {
    return '刚刚';
  }
  if (minutes < 60) {
    return `${minutes} 分钟前`;
  }
  const hours = Math.floor(minutes / 60);
  if (hours < 24) {
    return `${hours} 小时前`;
  }
  const days = Math.floor(hours / 24);
  return days < 30 ? `${days} 天前` : formatDay(value);
}
