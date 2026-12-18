/**
 * `AI.Model` Layers on OpenAI, through Effect AI's `@effect/ai-openai`.
 *
 * @module
 */
import { OpenAiClient, OpenAiLanguageModel, OpenAiWorkloadIdentity } from "@effect/ai-openai";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import { type OidcSource, identityTokenFor, workloadHttp } from "../internal/WorkloadIdentity.ts";
import type { List } from "../Middleware.ts";
import type { ModelClass, ModelOptions as HarnessOptions } from "../Model.ts";

/** Public identifiers for a preconfigured OpenAI federation trust. */
export interface WorkloadIdentity extends OidcSource {
  /** The registered OpenAI identity provider (wip_...). */
  readonly identityProviderId: string;
  /** The project service account (svc_acct_...) the token acts as. */
  readonly serviceAccountId: string;
}

/** Which of OpenAI's models answers, and how to authenticate. */
export interface ModelOptions extends HarnessOptions {
  /** The model's id at OpenAI, e.g. `"gpt-5.4-mini"`. */
  readonly model: (string & {}) | OpenAiLanguageModel.Model;
  /**
   * The OpenAI API key. A `Config` is read where the Layer is built, in
   * the runtime's Construction phase, so the deploy binds it as a secret.
   *
   * @default Config.Redacted("OPENAI_API_KEY")
   */
  readonly apiKey?: Config.Config<Redacted.Redacted<string>> | Redacted.Redacted<string>;
  /**
   * The base URL of the API, to go through a proxy or a compatible endpoint.
   *
   * @default OpenAI's own API
   */
  readonly apiUrl?: string;
  /** Exchange a host OIDC assertion for short-lived access. Omit `apiKey` and `apiUrl`. */
  readonly workloadIdentity?: WorkloadIdentity;
  /** Request parameters every call is made with: `temperature, reasoning`, and the rest of OpenAI's. */
  readonly parameters?: Omit<typeof OpenAiLanguageModel.Config.Service, "model">;
}

/**
 * Back a model with one of OpenAI's. By default the key comes from
 * `OPENAI_API_KEY`. Pass `apiKey` to override it or `workloadIdentity` to
 * authenticate with the host's OIDC identity.
 *
 * **Example:** A model on OpenAI
 * ```typescript
 * import * as AI from "@alchemy.run/ai";
 * import * as AIOpenAI from "@alchemy.run/ai/OpenAI";
 *
 * export class Smart extends AI.Model<Smart>()("smart") {}
 *
 * export const SmartLive = AIOpenAI.Model(Smart, { model: "gpt-5.4-mini" });
 * ```
 *
 * **Example:** A key of your own naming, and parameters
 * ```typescript
 * import * as AI from "@alchemy.run/ai";
 * import * as AIOpenAI from "@alchemy.run/ai/OpenAI";
 * import * as Config from "effect/Config";
 *
 * export class Smart extends AI.Model<Smart>()("smart") {}
 *
 * export const SmartLive = AIOpenAI.Model(Smart, {
 *   model: "gpt-5.4-mini",
 *   apiKey: Config.Redacted("TEAM_OPENAI_API_KEY"),
 *   parameters: { temperature: 0 },
 * });
 * ```
 *
 * @layer
 * @provides AI.Model
 * @peer @effect/ai-openai
 */
export const Model = <Self, const Ms extends List = List>(
  model: ModelClass<Self, string, Ms>,
  { model: id, apiKey, workloadIdentity: identity, apiUrl, parameters, ...harness }: ModelOptions,
): Layer.Layer<Self, Config.ConfigError> =>
  Layer.unwrap(
    Effect.gen(function* () {
      const languageModel = OpenAiLanguageModel.layer({ model: id, config: parameters });
      if (identity !== undefined) {
        const identityToken = yield* identityTokenFor(identity, apiKey, apiUrl);
        return model.layer(
          languageModel.pipe(
            Layer.provide(OpenAiClient.layer({})),
            Layer.provide(
              OpenAiWorkloadIdentity.layer({
                identityToken,
                identityProviderId: identity.identityProviderId,
                serviceAccountId: identity.serviceAccountId,
              }),
            ),
            Layer.provide(workloadHttp),
          ),
          harness,
        );
      }
      // Read here, while the runtime is constructed: that is what binds the secret.
      const source = apiKey ?? Config.Redacted("OPENAI_API_KEY");
      const key = Redacted.isRedacted(source) ? source : yield* source;
      return model.layer(
        languageModel.pipe(
          Layer.provide(OpenAiClient.layer({ apiKey: key, apiUrl })),
          Layer.provide(FetchHttpClient.layer),
        ),
        harness,
      );
    }),
  );
