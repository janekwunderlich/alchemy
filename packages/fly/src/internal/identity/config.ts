import * as Schema from "effect/Schema";

export const TailscaleTag = Schema.String.check(Schema.isPattern(/^tag:[a-z][a-z0-9-]*$/));
export const Tailnet = Schema.String.check(Schema.isPattern(/^[a-zA-Z0-9][a-zA-Z0-9.-]+$/));
export const isClientId = Schema.is(
  Schema.String.check(Schema.isPattern(/^(?!tskey-)[a-zA-Z0-9_-]{1,128}$/)),
);
export const audienceFor = (id: string) => "api.tailscale.com/" + id;

const id = Schema.String.check(Schema.isPattern(/^[a-zA-Z0-9_-]+$/));
const slug = Schema.String.check(Schema.isPattern(/^[a-z0-9]+(?:-[a-z0-9]+)*$/));
const audience = Schema.String.check(Schema.isPattern(/^\S+$/));

export const Grant = Schema.Struct({
  app: Schema.Struct({ org: slug, orgId: id, name: slug, appId: id }),
  target: Schema.Union([
    Schema.Struct({
      provider: Schema.Literal("openai"),
      identityProviderId: id,
      projectId: id,
      serviceAccountId: id,
      audience,
      scope: Schema.String.check(Schema.isPattern(/^[a-zA-Z0-9_.:-]+$/)),
    }),
    Schema.Struct({
      provider: Schema.Literal("anthropic"),
      issuerId: id,
      organizationId: id,
      serviceAccountId: id,
      workspaceId: id,
      audience,
    }),
    Schema.Struct({
      provider: Schema.Literal("tailscale"),
      tailnet: Tailnet,
      tag: TailscaleTag,
    }),
  ]),
});
export type Grant = typeof Grant.Type;

export const validId = Schema.is(id);

export function targetOf({ app, target }: Grant) {
  switch (target.provider) {
    case "openai":
      return [
        app,
        target.provider,
        target.identityProviderId,
        target.projectId,
        target.serviceAccountId,
      ];
    case "anthropic":
      return [
        app,
        target.provider,
        target.organizationId,
        target.issuerId,
        target.serviceAccountId,
        target.workspaceId,
      ];
    case "tailscale":
      return [app, target.provider, target.tailnet];
  }
}
