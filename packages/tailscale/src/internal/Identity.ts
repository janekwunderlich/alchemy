import * as Schema from "effect/Schema";

export const TailscaleTag = Schema.String.check(Schema.isPattern(/^tag:[a-z][a-z0-9-]*$/));
export const Tailnet = Schema.String.check(Schema.isPattern(/^[a-zA-Z0-9][a-zA-Z0-9.-]+$/));
export const isClientId = Schema.is(
  Schema.String.check(Schema.isPattern(/^(?!tskey-)[a-zA-Z0-9_-]{1,128}$/)),
);
