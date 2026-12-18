import * as Anthropic from "@alchemy.run/ai/Anthropic/FederationRule";
import * as OpenAI from "@alchemy.run/ai/OpenAI/FederationRule";
import * as Fly from "@alchemy.run/fly";
import * as Tailscale from "@alchemy.run/tailscale";
import * as Alchemy from "alchemy";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";

const Target = Schema.fromJsonString(
  Schema.Union([
    Schema.Struct({
      provider: Schema.Literal("openai"),
      identityProviderId: Schema.String,
      projectId: Schema.String,
      serviceAccountId: Schema.String,
      audience: Schema.String,
      scope: Schema.String,
    }),
    Schema.Struct({
      provider: Schema.Literal("anthropic"),
      issuerId: Schema.String,
      organizationId: Schema.String,
      workspaceId: Schema.String,
      serviceAccountId: Schema.String,
      audience: Schema.String,
      tokenLifetimeSeconds: Schema.optional(Schema.Number),
    }),
    Schema.Struct({
      provider: Schema.Literal("tailscale"),
      tailnet: Schema.String,
      tag: Schema.String,
    }),
  ]),
);

export default Alchemy.Stack(
  "FlyWorkloadIdentity",
  {
    providers: Layer.mergeAll(
      Fly.providers(),
      OpenAI.providers(),
      Anthropic.providers(),
      Tailscale.providers(),
    ),
    state: Alchemy.localState(),
  },
  Effect.gen(function* () {
    const app = Fly.App.lookup({ name: yield* Config.String("FLY_APP") });
    const identity = Fly.appIdentity(app);
    const target = yield* Config.schema(Target, "GRANT_TARGET");
    switch (target.provider) {
      case "openai": {
        const { identityProviderId, projectId, serviceAccountId, audience, scope } = target;
        const rule = yield* OpenAI.FederationRule("OpenAI", {
          identity,
          identityProviderId,
          projectId,
          serviceAccountId,
          audience,
          scope,
        });
        return {
          ruleId: rule.federationRuleId,
          workloadIdentity: { identityProviderId, serviceAccountId, audience },
        };
      }
      case "anthropic": {
        const {
          organizationId,
          issuerId,
          workspaceId,
          serviceAccountId,
          audience,
          tokenLifetimeSeconds,
        } = target;
        const rule = yield* Anthropic.FederationRule("Anthropic", {
          identity,
          issuerId,
          workspaceId,
          serviceAccountId,
          audience,
          tokenLifetimeSeconds,
        });
        return {
          workloadIdentity: {
            organizationId,
            workspaceId,
            serviceAccountId,
            audience,
            federationRuleId: rule.federationRuleId,
          },
        };
      }
      case "tailscale": {
        const { tailnet, tag } = target;
        const client = yield* Tailscale.FederatedIdentity("Device", { identity, tailnet, tag });
        return { clientId: client.clientId, audience: client.audience, tailnet, tag };
      }
    }
  }),
);
