// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';

// Astro's telemetry is switched off in the package scripts. To be sure on
// your own machine too: export ASTRO_TELEMETRY_DISABLED=1 (or run
// `pnpm astro telemetry disable`).

export default defineConfig({
  // Public address: canonical URLs and the sitemap use it.
  site: 'https://gateway.ployrix.com',
  integrations: [
    starlight({
      title: 'Ployrix Gateway',
      description:
        'Guide for installing, running and developing Ployrix Gateway, a reverse proxy with automatic HTTPS.',
      // English is served at the site root. Add a language here, then create
      // src/content/docs/<code>/ (see "Translating the documentation").
      defaultLocale: 'root',
      locales: {
        root: { label: 'English', lang: 'en' },
        tr: { label: 'Türkçe', lang: 'tr' },
      },
      // Icons and the social card come from scripts/make-icons.mjs.
      favicon: '/favicon.ico',
      head: [
        { tag: 'link', attrs: { rel: 'icon', type: 'image/png', sizes: '32x32', href: '/favicon-32.png' } },
        { tag: 'link', attrs: { rel: 'apple-touch-icon', href: '/apple-touch-icon.png' } },
        { tag: 'meta', attrs: { property: 'og:image', content: 'https://gateway.ployrix.com/og.png' } },
        { tag: 'meta', attrs: { property: 'og:image:width', content: '1200' } },
        { tag: 'meta', attrs: { property: 'og:image:height', content: '630' } },
        { tag: 'meta', attrs: { property: 'og:image:alt', content: 'Ployrix Gateway: a reverse proxy and web host in one static Rust binary.' } },
        { tag: 'meta', attrs: { name: 'twitter:image', content: 'https://gateway.ployrix.com/og.png' } },
      ],
      social: [
        { icon: 'github', label: 'GitHub', href: 'https://github.com/ployrix/gateway' },
      ],
      editLink: {
        baseUrl: 'https://github.com/ployrix/gateway/edit/main/website/',
      },
      plugins: [starlightLinksValidator()],
      sidebar: [
        {
          label: 'Start',
          translations: { tr: 'Başlangıç' },
          items: [
            { slug: 'start/what-is-it' },
            { slug: 'start/quick-start' },
            { slug: 'start/concepts' },
            { slug: 'start/request-flow' },
          ],
        },
        {
          label: 'Guides',
          translations: { tr: 'Rehberler' },
          items: [
            { slug: 'guides/install-server' },
            { slug: 'guides/https-lets-encrypt' },
            { slug: 'guides/add-second-site' },
            { slug: 'guides/load-balance' },
            { slug: 'guides/redirects' },
            { slug: 'guides/rate-limit' },
            { slug: 'guides/cache-responses' },
            { slug: 'guides/static-files' },
            { slug: 'guides/protect-login' },
            { slug: 'guides/waf' },
            { slug: 'guides/cli-token' },
            { slug: 'guides/migrate' },
          ],
        },
        {
          label: 'Install',
          translations: { tr: 'Kurulum' },
          items: [
            { slug: 'install' },
            { slug: 'install/docker' },
            { slug: 'install/from-source' },
            { slug: 'install/kubernetes' },
            { slug: 'install/kubernetes-ingress' },
          ],
        },
        {
          label: 'Configure',
          translations: { tr: 'Yapılandırma' },
          items: [
            { slug: 'configure/config-file' },
            { slug: 'configure/routing' },
            { slug: 'configure/upstreams' },
            { slug: 'configure/tls-acme' },
            { slug: 'configure/http-protocols' },
            { slug: 'configure/caching' },
            { slug: 'configure/limits' },
            { slug: 'configure/security' },
            { slug: 'configure/static-php' },
            { slug: 'configure/api-ai' },
            { slug: 'configure/headers-errors' },
            { slug: 'configure/modules-cluster' },
          ],
        },
        {
          label: 'Manage',
          translations: { tr: 'Yönetim' },
          items: [
            { slug: 'manage/admin-panel' },
            { slug: 'manage/cli' },
            { slug: 'manage/terminal-ui' },
            { slug: 'manage/admin-api' },
            { slug: 'manage/gitops' },
            { slug: 'manage/alerts' },
            { slug: 'manage/backup' },
            { slug: 'manage/updates' },
            { slug: 'manage/nodes' },
          ],
        },
        {
          label: 'Operate',
          translations: { tr: 'İşletim' },
          items: [
            { slug: 'operate/production' },
            { slug: 'operate/observability' },
            { slug: 'operate/doctor' },
            { slug: 'operate/troubleshooting' },
            { slug: 'operate/tuning' },
          ],
        },
        {
          label: 'Develop',
          translations: { tr: 'Geliştirme' },
          items: [
            { slug: 'develop/repository' },
            { slug: 'develop/build-and-test' },
            { slug: 'develop/panel-ui' },
            { slug: 'develop/extending' },
            { slug: 'develop/releases' },
            { slug: 'develop/security-policy' },
            { slug: 'develop/translating' },
          ],
        },
        {
          label: 'Reference',
          translations: { tr: 'Başvuru' },
          items: [
            { slug: 'reference/faq' },
            { slug: 'reference/glossary' },
          ],
        },
      ],
    }),
  ],
});
