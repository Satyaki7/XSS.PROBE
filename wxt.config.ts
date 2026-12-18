import { defineConfig } from 'wxt';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  modules: ['@wxt-dev/module-react'],
  manifest: {
    name: 'XSS.PROBE — XSSentinel',
    description:
      'Heuristic client-side XSS detection and conservative DOM mitigation engine.',
    permissions: ['activeTab', 'tabs', 'scripting', 'storage'],
  },
  vite: () => ({
    plugins: [tailwindcss()],
  }),
});
