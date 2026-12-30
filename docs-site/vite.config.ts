import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

/**
 * 文档站构建配置。
 *
 * base 用相对路径，产物可以挂到任意子路径下。
 */
export default defineConfig({
  base: './',
  plugins: [react()],
  server: {
    port: 5174,
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
  },
});
