import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './App';
import '@/styles/global.css';
// 质感层必须在 global.css 之后：它按 [data-preset] 覆盖外壳的圆角、投影与动效
import '@/theme/presets.css';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
