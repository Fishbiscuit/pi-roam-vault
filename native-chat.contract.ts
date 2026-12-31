import { admin, obj } from "@earendil-works/pi-roam/v1";
import { ModelProvider, type ModelId, type ProviderTypeId } from "@earendil-works/pi-roam/v1/providers";
import { vaultPlugin } from "./plugin.ts";

/** A local routing provider. The selected machine still owns execution and approval. */
export const VaultLocalModel = vaultPlugin.thing("vault-local", {
  version: 1,
  implements: ModelProvider,
  make: { atLeast: admin, for: "people" },
  input: obj({}),
  ticks: {},
});

export const nativeProviderName = "Vault Local";
export const nativeProviderType = "qz-aivault-local" as ProviderTypeId;
export const nativeModelId = "qz-aivault-pi-native-v1" as ModelId;
export const nativeModelApi = "qz-aivault-native";
export const vaultProjectTool = "vault_project";
export const nativeModel = {
  id: nativeModelId,
  name: "Pi in Vault · Native",
  api: nativeModelApi,
  provider: nativeProviderType,
  // pi-ai's model schema requires this field. The provider performs no transport.
  baseUrl: "http://127.0.0.1:0",
  input: ["text"],
  reasoning: false,
  contextWindow: 128_000,
  maxTokens: 16_384,
  cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
};
