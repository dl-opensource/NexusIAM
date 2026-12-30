import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

/**
 * 文档站构建配置。
 *
 * `base: './'`：产物用相对路径引用资源，可以挂到任意子路径或对象存储下。
 *
 * 正文与图片在仓库根的 `docs/`，不在本包目录内。构建期通过 `import.meta.glob` 以
 * `?raw` / `?url` 读入，因此 GitHub 上可以直接浏览 `docs/`，站点与仓库共用同一份内容。
 * 代价是这些文件位于 vite 的服务根之外，开发服务器必须显式放行上级目录，
 * 否则 `docs/` 下的请求会被 fs 访问控制拦下。
 */
export default defineConfig({
  base: './',
  plugins: [react()],
  server: {
    port: 5174,
    fs: {
      allow: ['..'],
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
  },
});
