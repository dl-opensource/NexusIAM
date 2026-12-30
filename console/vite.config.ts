import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const SRC_DIR = fileURLToPath(new URL('./src', import.meta.url));

// 后端所有对外路径。开发期统一走代理，浏览器视角是同源请求，
// 既绕开 CORS，也让 XSRF-TOKEN Cookie 能被 axios 正常读到并回传。
const BACKEND_TARGET = process.env.NEXUSIAM_BACKEND || 'http://127.0.0.1:8080';

const PROXY_PATHS = [
  '/api',
  // 开放 API：调用方用应用访问令牌直连后端，与控制台会话无关，但开发期也得能打通
  '/open',
  '/oauth2',
  '/userinfo',
  '/connect',
  '/saml2',
  '/cas',
  // 联邦登录只占 /sso/upstream/*，不能写成整个 '/sso'：控制台 SPA 自己用了 /sso/apps、
  // /sso/tokens、/sso/upstream-idps 等十条前端路由，整段转给后端的话，深链接或刷新这些
  // 页面会整页渲染出后端的 JSON 而不是 SPA。与 deploy/nginx/nexusiam.conf 的同名规则一致。
  // 键以 ^ 开头时 Vite 按正则匹配 req.url（含查询串），所以这里要显式放过 '?' 与结尾；
  // 用 '/sso/upstream' 前缀匹配会连 /sso/upstream-idps 一起吃掉。
  '^/sso/upstream(/|\\?|$)',
  '/scim',
  '/forward-auth',
  '/actuator',
  '/v3/api-docs',
  '/swagger-ui',
  '/.well-known',
];

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@': SRC_DIR,
    },
  },
  server: {
    host: '0.0.0.0',
    port: 5173,
    strictPort: false,
    proxy: Object.fromEntries(
      PROXY_PATHS.map((path) => [
        path,
        { target: BACKEND_TARGET, changeOrigin: true, secure: false },
      ]),
    ),
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
    // 600 而不是 1500：1500 是为了压掉 antd 单体 chunk 那条警告才调上去的，
    // 而那条警告说的正是真问题。现在最大 chunk 约 527 kB，留一点余量即可，
    // 再有人把整包 antd 钉回一个 chunk 会立刻重新报出来。
    chunkSizeWarningLimit: 600,
    rollupOptions: {
      output: {
        // 自然分包会把 antd 的共享运行时切分为数十个几 kB 的小块（其中 44 个小于 5 kB）。
        // 合并到 10 kB 门槛后降到 5 个，总字节还略降，而门户首屏成本不变。
        experimentalMinChunkSize: 10000,
        manualChunks: {
          react: ['react', 'react-dom', 'react-router-dom'],
          // 刻意不再给 antd 单独开 chunk：对象式 manualChunks 会把整包 antd 钉成一个
          // 所有路由都预载的单体，于是匿名的登录页也要为 Table / TreeSelect / Splitter /
          // Tour / Watermark 付钱——它一个都不渲染。交给 Rollup 按真实引用关系分包后，
          // 门户首屏从约 576 kB gzip 降到约 226 kB。前提是 ConsoleLayout 也改成懒加载，
          // 否则外壳的即时导入会把那些组件重新钉回入口。
        },
      },
    },
  },
});
