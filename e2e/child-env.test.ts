import { expect, test } from "bun:test";
import { childEnvironment } from "./child-env";

test("E2E children inherit no package-manager registry or proxy settings", () => {
  const poisoned = Object.fromEntries([
    "PIP_EXTRA_INDEX_URL", "UV_INDEX", "NPM_CONFIG_REGISTRY",
    "npm_config_userconfig", "PoEtRy_Repositories_Test_URL",
    "BUN_CONFIG_REGISTRY", "YARN_NPM_REGISTRY_SERVER", "PNPM_CONFIG_REGISTRY",
    "HTTPS_PROXY", "http_proxy", "ALL_PROXY", "PYTHONPATH", "REQUESTS_CA_BUNDLE", "COREPACK_ENABLE_NETWORK",
  ].map((key) => [key, "http://127.0.0.1:1/unexpected"]));
  const parent: Record<string, string> = { ...poisoned, PATH: "/fixture/bin", CI: "1" };
  expect(childEnvironment(parent)).toEqual({ PATH: "/fixture/bin", CI: "1", COREPACK_ENABLE_NETWORK: "0" });
  expect(parent.PIP_EXTRA_INDEX_URL).toBe(poisoned.PIP_EXTRA_INDEX_URL);
});
