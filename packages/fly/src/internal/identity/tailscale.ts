import { isDeepStrictEqual } from "node:util";
import * as Effect from "effect/Effect";
import {
  invalid,
  type FlyIdentity,
  type GrantApi,
  owner,
  type JsonObject,
  object,
  objects,
  type Request,
} from "./api.ts";
import { type Grant, audienceFor, isClientId } from "./config.ts";

export function tailscale(
  target: Extract<Grant["target"], { provider: "tailscale" }>,
  { issuer, claims, subject, name }: FlyIdentity,
  request: Request,
): GrantApi {
  const url = `https://api.tailscale.com/api/v2/tailnet/${target.tailnet}/keys`;
  const policy = {
    keyType: "federated",
    description: name,
    scopes: ["auth_keys"],
    tags: [target.tag],
    issuer,
    subject,
    customClaimRules: claims,
  };
  return {
    list: Effect.fn(function* (id?: string) {
      const { keys } = yield* request(url + "?all=true");
      if (!objects(keys)) return yield* invalid();
      const entries: JsonObject[] = [];
      for (const entry of keys) {
        if (!isClientId(entry.id)) return yield* invalid();
        if (id && entry.id !== id) continue;
        if (
          entry.invalid === true ||
          entry.revoked ||
          (entry.keyType && entry.keyType !== "federated")
        )
          continue;
        const key =
          entry.keyType === undefined ||
          entry.issuer === undefined ||
          entry.customClaimRules === undefined ||
          entry.description === undefined ||
          entry.scopes === undefined ||
          entry.tags === undefined ||
          entry.audience === undefined
            ? yield* request(url + "/" + entry.id)
            : entry;
        if (key.id !== entry.id || typeof key.keyType !== "string") return yield* invalid();
        if (key.keyType === "federated" && key.invalid !== true && !key.revoked) entries.push(key);
      }
      return entries;
    }),
    related: (key) =>
      key.issuer === issuer &&
      (key.subject === subject ||
        (object(key.customClaimRules) && key.customClaimRules.app_id === claims.app_id)),
    owner: (key) => owner(key.description, name),
    inScope: (key) =>
      key.keyType === "federated" &&
      key.invalid !== true &&
      !key.revoked &&
      isClientId(key.id) &&
      key.issuer === issuer &&
      key.audience === audienceFor(key.id),
    matches: (key) =>
      Effect.succeed(
        key.subject === subject &&
          isDeepStrictEqual(key.scopes, policy.scopes) &&
          isDeepStrictEqual(key.tags, policy.tags) &&
          isDeepStrictEqual(key.customClaimRules, claims),
      ),
    create: () => request(url, "POST", policy),
    update: (id) => request(url + "/" + id, "PUT", { ...policy, audience: audienceFor(id) }),
    revoke: (id) => Effect.asVoid(request(url + "/" + id, "DELETE")),
    access: (clientId) => ({
      clientId,
      audience: audienceFor(clientId),
      tag: target.tag,
      tailnet: target.tailnet,
    }),
  };
}
