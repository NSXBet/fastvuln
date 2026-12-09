import { expect, test } from "bun:test";
import { childEnvironment } from "./child-env";

test("E2E children inherit no package-manager registry or proxy settings", () => {
  const poisoned = Object.fromEntries([
    "PIP_EXTRA_INDEX_URL", "UV_INDEX", "NPM_CONFIG_REGISTRY",
    "npm_config_userconfig", "PoEtRy_Repositories_Test_URL",
    "BUN_CONFIG_REGISTRY", "BUN_OPTIONS", "YARN_NPM_REGISTRY_SERVER", "PNPM_CONFIG_REGISTRY",
    "PREFIX", "DESTDIR",
    "HTTPS_PROXY", "http_proxy", "ALL_PROXY", "PYTHONPATH", "REQUESTS_CA_BUNDLE", "COREPACK_ENABLE_NETWORK",
  ].map((key) => [key, "http://127.0.0.1:1/unexpected"]));
  const parent: Record<string, string> = { ...poisoned, PATH: "/fixture/bin", CI: "1" };
  expect(childEnvironment(parent)).toEqual({ PATH: "/fixture/bin", CI: "1", COREPACK_ENABLE_NETWORK: "0" });
  expect(parent.PIP_EXTRA_INDEX_URL).toBe(poisoned.PIP_EXTRA_INDEX_URL);
});

test("E2E children cannot inherit Git URL rewrites or transport overrides", () => {
  const inherited = {
    PATH: "/fixture/bin", GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: "url.https://example.invalid/.insteadOf",
    GIT_CONFIG_VALUE_0: "https://127.0.0.1/",
    GIT_CONFIG_PARAMETERS: "'url.https://example.invalid/.insteadOf=https://127.0.0.1/'",
    GIT_CONFIG_GLOBAL: "/outside/gitconfig", GIT_EXEC_PATH: "/outside/helpers",
  };
  const child = childEnvironment(inherited);
  for (const key of ["GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0",
    "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_GLOBAL", "GIT_EXEC_PATH"]) {
    expect(child[key]).toBeUndefined();
  }
});
