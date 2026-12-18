import * as Alchemy from "alchemy";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";
import { bootstrap, Grant } from "./src/grant.ts";

const GrantApp = Alchemy.Action("GrantFlyApp", (grant: Grant) => bootstrap(grant));

export default Alchemy.Stack(
  "FlyWorkloadIdentity",
  { providers: Layer.empty, state: Alchemy.localState() },
  Effect.gen(function* () {
    const grant = yield* Config.schema(Schema.fromJsonString(Grant), "FLY_GRANT");
    return yield* GrantApp(grant);
  }),
);
