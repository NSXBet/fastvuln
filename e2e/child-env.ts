export function childEnvironment(parent: Record<string, string | undefined>): Record<string, string | undefined> {
  // Fixture registries and indexes are set explicitly after this filter.
  const config = /^(?:PIP_|UV_|NPM_CONFIG_|POETRY_|BUN_CONFIG_)/i;
  const proxy = /^(?:HTTP|HTTPS|ALL|NO)_PROXY$/i;
  return Object.fromEntries(Object.entries(parent).filter(([key]) => !config.test(key) && !proxy.test(key)));
}
