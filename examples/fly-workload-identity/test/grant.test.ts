import { expect, test } from "bun:test";
import * as ConfigProvider from "effect/ConfigProvider";
import * as Effect from "effect/Effect";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import { bootstrap, type Grant } from "../src/grant.ts";

const app = { org: "example", orgId: "456", name: "example-jobs", appId: "123" };
const issuer = "https://oidc.fly.io/example";
const claims = { org_id: "456", app_id: "123", app_name: "example-jobs" };
const subject = "example:example-jobs:*";
const name = "fly-example-example-jobs";
const open = {
  provider: "openai",
  audience: "example-openai",
  identityProviderId: "wip_test",
  projectId: "proj_test",
  serviceAccountId: "svc_acct_test",
  scope: "test.inference",
} as const;
const claude = {
  provider: "anthropic",
  audience: "example-claude",
  issuerId: "fdis_test",
  organizationId: "00000000-0000-0000-0000-000000000000",
  serviceAccountId: "svac_test",
  workspaceId: "wrkspc_test",
} as const;
const tailnet = { provider: "tailscale", tailnet: "example.com", tag: "tag:reader" } as const;
const openIssuer = {
  id: "wip_test",
  issuer,
  enabled: true,
  audience: open.audience,
  verification: { type: "discovery", discovery_url: null },
};
const claudeIssuer = {
  id: "fdis_test",
  issuer_url: issuer,
  archived_at: null,
  jwks: { type: "discovery" },
};
const openRule = {
  name,
  enabled: true,
  project_id: open.projectId,
  service_account_id: open.serviceAccountId,
  attribute_matchers: claims,
  permissions: { type: "restricted", scopes: [open.scope] },
};
const openResult = { ...openRule, id: "wifr_1", workload_identity_provider_id: "wip_test" };
const claudeRule = {
  name,
  issuer_id: "fdis_test",
  target: { type: "service_account", service_account_id: "svac_test" },
  workspace_id: "wrkspc_test",
  applies_to_all_workspaces: false,
  oauth_scope: "workspace:inference",
  match: { audience: claude.audience, claims, subject_prefix: subject },
};
const claudeResult = {
  ...claudeRule,
  id: "fdrl_test",
  archived_at: null,
  workspace_ids: ["wrkspc_test"],
};
const tailRule = {
  description: name,
  keyType: "federated",
  issuer,
  subject,
  customClaimRules: claims,
  scopes: ["auth_keys"],
  tags: ["tag:reader"],
};
const tailResult = { ...tailRule, id: "client_test", audience: "api.tailscale.com/client_test" };
const providerUrl = "https://api.openai.com/v1/organization/workload_identity_providers/wip_test";
const tailUrl = "https://api.tailscale.com/api/v2/tailnet/example.com/keys";

const failure = (result: Promise<unknown>) =>
  result.then(
    () => {
      throw new Error("Expected the grant to be refused");
    },
    (error: unknown) => String(error),
  );

function fixture(...responses: unknown[]) {
  const requests: Request[] = [];
  const request = Object.assign(
    async (input: RequestInfo | URL, init?: RequestInit) => {
      requests.push(new Request(input, init));
      if (responses.length === 0) throw new Error("Unexpected request");
      const result = responses.shift();
      if (result instanceof Error) throw result;
      if (result instanceof Response) return result;
      return Response.json(result);
    },
    { preconnect: () => {} },
  );
  return {
    requests,
    run: (target: Grant["target"], source = app) =>
      Effect.runPromise(
        bootstrap({ target, app: source }).pipe(
          Effect.provideService(FetchHttpClient.Fetch, request),
          Effect.provide(
            ConfigProvider.layer(
              ConfigProvider.fromUnknown({
                OPENAI_ADMIN_KEY: "fake-openai",
                ANTHROPIC_ORG_ADMIN_TOKEN: "fake-anthropic",
                TAILSCALE_API_TOKEN: "fake-tailscale",
              }),
            ),
          ),
        ),
      ),
  };
}

test("maps exactly one Fly app to a restricted OpenAI service account", async () => {
  const s = fixture(openIssuer, { data: [], has_more: false }, openResult);
  expect(await s.run(open)).toEqual({
    workloadIdentity: {
      identityProviderId: open.identityProviderId,
      audience: open.audience,
      serviceAccountId: open.serviceAccountId,
    },
  });
  expect(s.requests.map((r) => r.url)).toEqual([
    providerUrl,
    providerUrl + "/federation_rules",
    providerUrl + "/federation_rules",
  ]);
  expect(s.requests.map((r) => r.method)).toEqual(["GET", "GET", "POST"]);
  for (const request of s.requests) {
    expect(request.headers.get("authorization")).toBe("Bearer fake-openai");
    expect(request.redirect).toBe("error");
  }
  expect(await s.requests[2].json()).toEqual(openRule);
});

test("finds a committed grant on a later page after its creation reply was lost", async () => {
  const s = fixture(
    openIssuer,
    { data: [], has_more: false },
    new Error("fake-openai"),
    openIssuer,
    { data: [{ id: "wifr_0", name: "other" }], last_id: "wifr_0", has_more: true },
    { data: [openResult], has_more: false },
  );
  expect(await failure(s.run(open))).toContain("Grant request failed");
  await s.run(open);
  expect(s.requests.filter((r) => r.method === "POST")).toHaveLength(1);
  expect(s.requests.at(-1)?.url).toEndWith("?after=wifr_0");
});

test("checks the issuer, app, permissions, and result of creation", async () => {
  for (const bad of [
    { issuer: issuer + "-staging" },
    { enabled: false },
    { audience: "other" },
    { verification: { type: "discovery", discovery_url: "https://elsewhere.invalid/" } },
  ]) {
    const s = fixture({ ...openIssuer, ...bad });
    expect(await failure(s.run(open))).toContain("Expected an enabled OpenAI provider");
    expect(s.requests).toHaveLength(1);
  }
  for (const bad of [
    { attribute_matchers: { org_id: app.orgId } },
    { permissions: { type: "service_account_default" } },
    { enabled: false },
  ]) {
    const s = fixture(openIssuer, { data: [{ ...openResult, ...bad }], has_more: false });
    expect(await failure(s.run(open))).toContain("Grant differs");
    expect(s.requests).toHaveLength(2);
  }
  const s = fixture(
    openIssuer,
    { data: [], has_more: false },
    { ...openResult, project_id: "proj_wrong" },
  );
  expect(await failure(s.run(open))).toContain("Grant differs");
});

test("targets a single Anthropic workspace and uses the deployer's admin OAuth session", async () => {
  const s = fixture(claudeIssuer, { data: [], next_page: null }, claudeResult);
  expect(await s.run(claude)).toEqual({
    workloadIdentity: {
      organizationId: claude.organizationId,
      audience: claude.audience,
      serviceAccountId: "svac_test",
      workspaceId: "wrkspc_test",
      federationRuleId: "fdrl_test",
    },
  });
  expect(s.requests[2].url).toBe("https://api.anthropic.com/v1/organizations/federation_rules");
  expect(await s.requests[2].json()).toEqual(claudeRule);
  for (const req of s.requests) {
    expect(req.headers.get("authorization")).toBe("Bearer fake-anthropic");
    expect(req.headers.get("anthropic-version")).toBe("2026-10-21");
    expect(req.headers.get("x-api-key")).toBeNull();
  }
});

test("checks every page and refuses an Anthropic rule with extra workspaces", async () => {
  const s = fixture(
    claudeIssuer,
    { data: [], next_page: "opaque/+" },
    {
      data: [{ ...claudeResult, workspace_ids: ["wrkspc_test", "wrkspc_other"] }],
      next_page: null,
    },
  );
  expect(await failure(s.run(claude))).toContain("Grant differs");
  expect(new URL(s.requests[2].url).searchParams.get("page")).toBe("opaque/+");
  expect(new URL(s.requests[2].url).searchParams.get("issuer_id")).toBe(claude.issuerId);
  expect(s.requests.every((r) => r.method === "GET")).toBe(true);
});

test("uses Tailscale's generated audience and returns no key material", async () => {
  const s = fixture({ keys: [] }, { ...tailResult, key: "discard-this-value" });
  expect(await s.run(tailnet)).toEqual({ clientId: tailResult.id, audience: tailResult.audience });
  expect(s.requests.map((r) => r.url)).toEqual([tailUrl + "?all=true", tailUrl]);
  expect(s.requests[1].headers.get("authorization")).toBe("Bearer fake-tailscale");
  expect(await s.requests[1].json()).toEqual(tailRule);
});

test("reads a Tailscale key summary before matching and refuses a broader grant", async () => {
  for (const policy of [tailResult, { ...tailResult, scopes: ["auth_keys", "devices:core"] }]) {
    const s = fixture({ keys: [{ id: "client_test" }] }, policy);
    if (policy === tailResult) await s.run(tailnet);
    else expect(await failure(s.run(tailnet))).toContain("Grant differs");
    expect(s.requests[1].url).toBe(tailUrl + "/client_test");
    expect(s.requests.every((r) => r.method === "GET")).toBe(true);
  }
});

test("rejects wildcard names, duplicate grants and malformed pagination before writing", async () => {
  const bad = fixture();
  expect(await failure(bad.run(open, { ...app, name: "*" }))).toContain("Invalid Fly grant");
  expect(await failure(bad.run({ ...tailnet, tag: "tag:*" }))).toContain("Invalid Fly grant");
  expect(bad.requests).toHaveLength(0);
  const duplicate = fixture({ keys: [tailResult, tailResult] });
  expect(await failure(duplicate.run(tailnet))).toContain("Ambiguous grant");
  expect(duplicate.requests).toHaveLength(1);
  const repeated = fixture(
    openIssuer,
    { data: [], has_more: true, last_id: "same" },
    { data: [], has_more: true, last_id: "same" },
  );
  expect(await failure(repeated.run(open))).toContain("Unexpected response");
  expect(repeated.requests.every((r) => r.method === "GET")).toBe(true);
});

test("recognizes equivalent grants created in the provider console under another name", async () => {
  const a = fixture(claudeIssuer, {
    data: [{ ...claudeResult, name: "console-rule" }],
    next_page: null,
  });
  const t = fixture({ keys: [{ ...tailResult, description: "console-identity" }] });
  await a.run(claude);
  await t.run(tailnet);
  expect([...a.requests, ...t.requests].every((r) => r.method === "GET")).toBe(true);
});

test("rejects incomplete list responses before creating a grant", async () => {
  const a = fixture(openIssuer, { data: [{}], has_more: false });
  expect(await failure(a.run(open))).toContain("Unexpected response");
  expect(a.requests).toHaveLength(2);
});

test("discards credentials in provider responses and transport failures", async () => {
  for (const result of [new Error("fake-openai"), new Response("fake-openai", { status: 403 })]) {
    const s = fixture(result);
    const error = await failure(s.run(open));
    expect(error).toContain("request failed");
    expect(error).not.toContain("fake-openai");
  }
});
