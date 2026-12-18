/**
 * `AI.Model` Layers on Anthropic, through Effect AI's `@effect/ai-anthropic`.
 *
 * @module
 */
import { AnthropicClient, AnthropicLanguageModel } from "@effect/ai-anthropic";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import {
  type OidcSource,
  type WithWorkloadIdentity,
  identifier,
  invalidIdentity,
  validSource,
  workloadClient,
} from "../internal/WorkloadIdentity.ts";
import type { List } from "../Middleware.ts";
import type { ModelClass, ModelOptions as HarnessOptions } from "../Model.ts";

/** Public identifiers for a preconfigured Anthropic federation trust. */
export interface WorkloadIdentity extends OidcSource {
  readonly organizationId: string;
  readonly federationRuleId: string;
  /** When specified, must match the rule's service account. */
  readonly serviceAccountId?: string;
  /** Required for rules covering multiple workspaces. */
  readonly workspaceId?: string;
}

/** Which of Anthropic's models answers, and with what key and parameters. */
export interface ModelOptions extends HarnessOptions {
  /** The model's id at Anthropic, e.g. `"claude-opus-5-5"`. */
  readonly model: (string & {}) | AnthropicLanguageModel.Model;
  /**
   * The Anthropic API key. A `Config` is read where the Layer is built, in
   * the runtime's Construction phase, so the deploy binds it as a secret.
   *
   * @default Config.Redacted("ANTHROPIC_API_KEY")
   */
  readonly apiKey?: Config.Config<Redacted.Redacted<string>> | Redacted.Redacted<string>;
  /**
   * The base URL of the API, to go through a proxy or a compatible endpoint.
   *
   * @default Anthropic's own API
   */
  readonly apiUrl?: string;
  /** Request parameters every call is made with: `max_tokens, temperature`, and the rest of Anthropic's. */
  readonly parameters?: Omit<typeof AnthropicLanguageModel.Config.Service, "model">;
}

/**
 * Back a model with one of Anthropic's. By default the key comes from
 * `ANTHROPIC_API_KEY`. Pass `apiKey` to override it or `workloadIdentity` to
 * authenticate with the host's OIDC identity.
 *
 * **Example:** A model on Anthropic
 * ```typescript
 * import * as AI from "@alchemy.run/ai";
 * import * as AIAnthropic from "@alchemy.run/ai/Anthropic";
 *
 * export class Smart extends AI.Model<Smart>()("smart") {}
 *
 * export const SmartLive = AIAnthropic.Model(Smart, { model: "claude-opus-5-5" });
 * ```
 *
 * **Example:** Saying what the model can take
 * ```typescript
 * import * as AI from "@alchemy.run/ai";
 * import * as AIAnthropic from "@alchemy.run/ai/Anthropic";
 *
 * export class Smart extends AI.Model<Smart>()("smart") {}
 *
 * export const SmartLive = AIAnthropic.Model(Smart, {
 *   model: "claude-opus-5-5",
 *   contextWindow: 200_000,
 *   images: true,
 * });
 * ```
 *
 * **Example:** A key of your own naming, and parameters
 * ```typescript
 * import * as AI from "@alchemy.run/ai";
 * import * as AIAnthropic from "@alchemy.run/ai/Anthropic";
 * import * as Config from "effect/Config";
 *
 * export class Smart extends AI.Model<Smart>()("smart") {}
 *
 * export const SmartLive = AIAnthropic.Model(Smart, {
 *   model: "claude-opus-5-5",
 *   apiKey: Config.Redacted("TEAM_ANTHROPIC_API_KEY"),
 *   parameters: { temperature: 0 },
 * });
 * ```
 *
 * @layer
 * @provides AI.Model
 * @peer @effect/ai-anthropic
 */
export const Model = <Self, const Ms extends List = List>(
  model: ModelClass<Self, string, Ms>,
  {
    model: id,
    apiKey,
    workloadIdentity: identity,
    apiUrl,
    parameters,
    ...harness
  }: WithWorkloadIdentity<ModelOptions, WorkloadIdentity>,
): Layer.Layer<Self, Config.ConfigError> =>
  Layer.unwrap(
    Effect.gen(function* () {
      const languageModel = AnthropicLanguageModel.layer({ model: id, config: parameters });
      if (identity !== undefined) {
        if (
          apiKey !== undefined ||
          apiUrl !== undefined ||
          !validSource(identity) ||
          !identifier(identity.organizationId) ||
          !identifier(identity.federationRuleId) ||
          (identity.serviceAccountId !== undefined && !identifier(identity.serviceAccountId)) ||
          (identity.workspaceId !== undefined && !identifier(identity.workspaceId))
        ) {
          return yield* Effect.fail(invalidIdentity);
        }
        return model.layer(
          languageModel.pipe(
            Layer.provide(AnthropicClient.layer({})),
            Layer.provide(
              workloadClient({
                audience: identity.audience,
                oidcToken: identity.oidcToken,
                endpoint: "https://api.anthropic.com/v1/oauth/token",
                modelUrl: "https://api.anthropic.com/v1/messages",
                body: (jwt) => ({
                  grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
                  assertion: jwt,
                  federation_rule_id: identity.federationRuleId,
                  organization_id: identity.organizationId,
                  service_account_id: identity.serviceAccountId,
                  workspace_id: identity.workspaceId,
                }),
              }),
            ),
          ),
          harness,
        );
      }
      // Read here, while the runtime is constructed: that is what binds the secret.
      const source = apiKey ?? Config.Redacted("ANTHROPIC_API_KEY");
      const key = Redacted.isRedacted(source) ? source : yield* source;
      return model.layer(
        languageModel.pipe(
          Layer.provide(AnthropicClient.layer({ apiKey: key, apiUrl })),
          Layer.provide(FetchHttpClient.layer),
        ),
        harness,
      );
    }),
  );
