/** @type {import('next').NextConfig} */

const path = require('path');

const backendUrl =
  process.env.BACKEND_URL || process.env.NEXT_PUBLIC_BACKEND_URL || 'http://localhost:8000';

// Intentionally do not wrap with @sentry/nextjs `withSentryConfig`. That plugin
// warns/fails builds without org auth tokens. Opt-in reporting uses
// instrumentation*.ts + sentry.*.config.ts only when a DSN env var is set.

const isForensicsEdition = process.env.NEXT_PUBLIC_FE_EDITION === 'forensics';

const loginSsoTarget = isForensicsEdition
  ? './enterprise/sso/login-extras.tsx'
  : './lib/login/sso-stub.tsx';

const forensicsAiRoot = isForensicsEdition
  ? path.join(__dirname, 'enterprise', 'investigation-ai')
  : path.join(__dirname, 'lib', 'investigation-ai-stubs');

const nextConfig = {
  output: 'standalone',
  reactStrictMode: true,
  turbopack: {
    resolveAlias: {
      '@/lib/login/sso-extras': loginSsoTarget,
      '@/forensics-ai': forensicsAiRoot,
    },
  },
  webpack: (config) => {
    config.resolve.alias = {
      ...config.resolve.alias,
      '@/forensics-ai': forensicsAiRoot,
      '@/lib/login/sso-extras': path.join(__dirname, loginSsoTarget.replace(/^\.\//, '')),
    };
    return config;
  },
  // Next otherwise 308s `/api/.../` to a path with no slash. That redirect is not
  // the Django API, so POSTs such as creating an organization come back as `{}`.
  skipTrailingSlashRedirect: true,
  // Copilot turns (digest + tools) can run up to ~60s; default rewrite timeout is 30s
  // and the browser reports that as Failed to fetch / CORS.
  experimental: {
    proxyTimeout: 120_000,
  },
  // Lint is enforced by `npm run lint` in verify.sh / CI (next.config eslint option removed in Next 16).
  async redirects() {
    return [
      {
        source: '/dashboard',
        destination: '/',
        permanent: false,
      },
      {
        source: '/cases',
        destination: '/organizations',
        permanent: false,
      },
      {
        source: '/case/:id',
        destination: '/organization/:id',
        permanent: false,
      },
      {
        source: '/case/:id/:path*',
        destination: '/organization/:id/:path*',
        permanent: false,
      },
      {
        source: '/organization/:id/master-timeline',
        destination: '/organization/:id/incident-timeline',
        permanent: true,
      },
      {
        source: '/organization/:id/users',
        destination: '/organization/:id/identities',
        permanent: true,
      },
      {
        source: '/organization/:id/user/:username',
        destination: '/organization/:id/identities?q=:username',
        permanent: true,
      },
    ];
  },
  async rewrites() {
    return [
      {
        source: '/api/:path*',
        destination: `${backendUrl.replace(/\/$/, '')}/api/:path*`,
      },
      {
        source: '/media/:path*',
        destination: `${backendUrl.replace(/\/$/, '')}/media/:path*`,
      },
    ];
  },
};

module.exports = nextConfig;
