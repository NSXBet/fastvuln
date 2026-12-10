export function childEnvironment(parent: Record<string, string | undefined>): Record<string, string | undefined> {
  // Fixture registries and indexes are set explicitly after this filter.
  const config = /^(?:PIP_|UV_|NPM_CONFIG_|POETRY_|BUN_CONFIG_|YARN_|PNPM_|GIT_|PREFIX$|DESTDIR$)/i;
  const proxy = /^(?:HTTP|HTTPS|ALL|NO)_PROXY$/i;
  const startup = /^(BUN_OPTIONS|PYTHONPATH|VIRTUAL_ENV|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|SSL_CERT_FILE|SSL_CERT_DIR|NODE_EXTRA_CA_CERTS|NODE_TLS_REJECT_UNAUTHORIZED)$/i;
  const env = Object.fromEntries(Object.entries(parent).filter(([key]) => !config.test(key) && !proxy.test(key) && !startup.test(key)));
  return { ...env, COREPACK_ENABLE_NETWORK: "0" };
}
