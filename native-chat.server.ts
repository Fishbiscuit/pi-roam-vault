import {
  callerKeyOf, constant, forbidden, invalid,
  type FacetHost, type FacetSelf, type PiRoamPrincipal,
} from "@earendil-works/pi-roam/v1";
import type { ModelsRefreshedAt, PromptCache } from "@earendil-works/pi-roam/v1/providers";
import { OwnerAccess, thingServer } from "@earendil-works/pi-roam/v1/server";
import { ModelDefinitions, ModelRows, modelRows } from "@earendil-works/pi-roam/v1/server/providers";
import { VaultLocalModel, nativeModel, nativeModelId, nativeProviderName, nativeProviderType } from "./native-chat.contract.ts";
import { vaultPlugin } from "./plugin.ts";

const rows = vaultPlugin.local("native-chat-model-rows", { version: 1, params: {}, members: { rows: ModelRows } });
const noCache: PromptCache = { retention: "short", warm: false };

export function registerNativeChatServer(host: FacetHost<PiRoamPrincipal>, self: FacetSelf) {
  host.serve(rows, (_params, object) => ({
    rows: modelRows(object, constant([{
      model: nativeModel.id, name: nativeModel.name, reasoning: nativeModel.reasoning,
      contextWindow: nativeModel.contextWindow, cost: nativeModel.cost,
    }])),
  }));
  thingServer(host, VaultLocalModel, {
    policy: { restrict: {} },
    making: async ({ by }, ctx) => {
      if (by.kind !== "person" ||
          (await ctx.get(OwnerAccess, { callerKey: callerKeyOf({ kind: "person", person: by.person }) })).owner.value !== true) {
        throw forbidden("Only a Pi owner can add the Vault Local model.");
      }
    },
    implement: ({ self: object }) => ({
      info: constant({
        providerType: nativeProviderType, providerName: nativeProviderName,
        method: "api_key" as const, status: "signedIn" as const, catalog: { kind: "listed" as const },
      }),
      models: object.list("models", object.get(rows, {}).rows).value,
      authorize: async ({ model }) => {
        if (model !== undefined && model !== nativeModelId) throw forbidden("Vault Local does not offer this model.");
        return { auth: {} };
      },
      signInAgain: async () => { throw invalid("args", "Vault Local does not use a sign-in."); },
      modelsRefreshedAt: constant<ModelsRefreshedAt>({ kind: "none" }),
      refreshModels: async () => { throw invalid("args", "Vault Local has a fixed model."); },
      promptCache: constant(noCache),
      setPromptCache: async () => noCache,
    }),
  });
  self.contribute(ModelDefinitions, [{
    kind: VaultLocalModel.name,
    definition: async (_provider, model) => model === nativeModelId ? nativeModel : undefined,
  }]);
}
