import * as Fly from "@alchemy.run/fly";
import * as Alchemy from "alchemy";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";

export default Alchemy.Stack(
  "FlyWorkloadIdentity",
  { providers: Fly.providers(), state: Alchemy.localState() },
  Effect.gen(function* () {
    const config = yield* Config.schema(
      Schema.fromJsonString(Fly.WorkloadIdentityGrantProps),
      "FLY_GRANT",
    );
    const grant = yield* Fly.WorkloadIdentityGrant("Grant", config);
    return { ownership: grant.ownership, access: grant.access };
  }),
);
