/**
 * 文档图片资源。
 *
 * 图片放在 `docs/img/` 下，与正文同级：GitHub 网页能直接渲染这些相对路径，
 * 站点则通过 `?url` 导入拿到带内容哈希的产物地址，两边共用一份文件、没有副本。
 *
 * 命名约定：`<界面>-<页面>.png`，例如 `console-users.png`、`login-upstream.png`。
 */
const RESOLVED = import.meta.glob('../../docs/img/**/*.{png,jpg,jpeg,webp,svg,gif}', {
  query: '?url',
  import: 'default',
  eager: true,
}) as Record<string, string>;

const BY_KEY = new Map<string, string>(
  Object.entries(RESOLVED).map(([modulePath, url]) => [modulePath.replace(/^\.\.\/\.\.\//, ''), url]),
);

/**
 * 取图片的站点地址。
 *
 * @param key 以 `docs/` 起始的相对路径，例如 `img/console-users.png`
 * @returns 打包后的资源地址；未命中时原样返回，让问题在页面上可见而不是被静默替换
 */
export function docImage(key: string): string {
  return BY_KEY.get(key) ?? key;
}

export const DOC_IMAGE_COUNT = BY_KEY.size;
