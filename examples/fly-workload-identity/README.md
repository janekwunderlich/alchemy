# Authorize one Fly app

Use `Fly.WorkloadIdentityGrant` in a separate stack to manage one OpenAI mapping, Anthropic federation rule or Tailscale federated identity. Only the operator running the stack needs administrative access. The output contains public settings for the selected app. It never creates a service account, an API key or a Machine.

[Fly signs each token](https://fly.io/docs/security/openid-connect/) on behalf of a Machine. The rule checks the organization's issuer and exact `org_id`, `app_id` and `app_name` claims. Machine replacements keep working. All Machines in the same app share this trust boundary. Give workloads with different privileges separate Fly apps.

## Choose one target

Set `FLY_GRANT` to a JSON object with `app` and `target`. Use the string values Fly puts in the identity claims. The app name goes in `name`, the organization slug in `org`. Keep credentials out of this input because Alchemy stores it.

```json
{
  "app": {
    "org": "example",
    "orgId": "456",
    "name": "example-api",
    "appId": "123"
  },
  "target": {
    "provider": "anthropic",
    "issuerId": "fdis_example",
    "organizationId": "00000000-0000-0000-0000-000000000000",
    "workspaceId": "wrkspc_example",
    "serviceAccountId": "svac_example",
    "audience": "https://api.anthropic.com"
  }
}
```

For the model providers, first register `https://oidc.fly.io/<org>` using standard OIDC discovery and choose an existing service account. Use separate audiences for separate providers. The stack checks the issuer and leaves its lifecycle with the organization.

| Target | Fields in `target` besides `provider` | Credential for this deployment only |
| --- | --- | --- |
| [`openai`](https://developers.openai.com/api/docs/guides/workload-identity-federation) | `identityProviderId`, `projectId`, `serviceAccountId`, matching `audience`, one permitted inference `scope` | `OPENAI_ADMIN_KEY` with access to the provider and its federation rules |
| [`anthropic`](https://platform.claude.com/docs/en/api/http/organization/federation/rules/create) | See the example above. Use the organization UUID. Grants `workspace:inference` for one workspace. | `ANTHROPIC_ORG_ADMIN_TOKEN` from an OAuth session with `org:admin`. Anthropic rejects Admin API keys here. |
| [`tailscale`](https://tailscale.com/docs/features/workload-identity-federation) | `tailnet` (explicit DNS name) and one ACL `tag`, such as `tag:reader`. Grants only `auth_keys`. | `TAILSCALE_API_TOKEN` authorized to read and manage federated identities for that tag (see [trust credential scopes](https://tailscale.com/docs/reference/trust-credentials)) |

## Run the stack

Run these commands in this directory. Supply the selected provider's admin credential through the deployer's secret store. Even a plan may read the provider. Use a separate stage per Fly app and target, keep its local state and run only one deployment at a time.

```sh
pnpm exec alchemy plan --stage example-api-anthropic
pnpm exec alchemy deploy --stage example-api-anthropic
```

The output reports who owns the grant and gives the app its public settings in `access`. For OpenAI and Anthropic, `access.workloadIdentity` contains the IDs and audience the app needs for token exchange. Keep the admin credential off the Machine.

- **Stack-owned.** Alchemy stamps the grant with its resource instance ID and saves the provider's ID. If a write fails after reaching the provider, wait for its inventory to reflect the change and retry the same stage. The marker lets Alchemy find an interrupted creation.
- **External.** An existing grant with the same policy stays under its original owner's control. Alchemy never edits or revokes it. Ambiguous matches, conflicting policies and grants owned by another stack stop the deployment.

## Enroll a Fly Machine in Tailscale

Use the `tailscale` target with a tag your tailnet policy permits. Set three public environment variables on the Machine from the deployment output.

| Machine setting | Output |
| --- | --- |
| `TS_CLIENT_ID` | `access.clientId` |
| `TS_TAILNET` | `access.tailnet` |
| `TS_TAG` | `access.tag` |

Run [enroll.ts](./enroll.ts) on the Machine at startup, after starting `tailscaled` and before handing control to the app. It calls `Fly.enrollTailscale`. The image needs a POSIX shell, `cat` and a [Tailscale CLI with workload identity support](https://tailscale.com/docs/features/workload-identity-federation). The startup process needs access to both the daemon socket and Fly's `/.fly/api`. Keep that access separate from processes that don't need it.

The helper checks the current tailnet and tag before reusing a connection. For a fresh login it derives the audience from the public client ID, requests one Machine token and pipes it to `tailscale up`. No reusable join key is required. A device awaiting approval must be approved in the Tailscale console. The helper leaves stopped or mismatched connections alone and fails startup.

New devices are ephemeral by default. For a persistent Machine, mount the daemon state on a volume and pass `ephemeral: false`. Use `socket` for a non-default daemon socket.

## Check and revoke access

`pnpm exec alchemy drift --stage example-api-anthropic` checks the saved grant against the provider. Review the result before accepting a repair. Deployment can restore the declared claims, scopes or Tailscale tag. It stops if the grant disappears, an OpenAI rule is disabled, ownership changes or an Anthropic rule's workspace access changes. A deliberate revocation must survive a redeploy. To grant access again after an out-of-band removal, destroy the old stage first.

```sh
pnpm exec alchemy destroy --stage example-api-anthropic
```

Destroy checks the provider ID and ownership marker before [deleting an OpenAI rule](https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/workload_identity_providers/subresources/federation_rules/methods/delete), [archiving an Anthropic rule](https://platform.claude.com/docs/en/manage-claude/wif-admin-api) or [revoking a Tailscale identity](https://tailscale.com/docs/reference/trust-credentials). It leaves issuers, service accounts, external grants and enrolled devices alone. Treat already issued tokens as valid until expiry unless the provider confirms otherwise. Losing the local state also loses the evidence needed for automatic revocation.

## Verify in an isolated account

The repository's live test creates and revokes real access. Use only a disposable app and a dedicated provider account with no existing matching rule. Set `FLY_TEST_GRANT` to its public configuration in the format above and `FLY_TEST_GRANT_UPDATE` to a second permitted OpenAI scope, Anthropic audience or Tailscale tag. Supply the matching admin credential. From the repository root, run `pnpm test:integration test/Fly/WorkloadIdentityGrant.test.ts --retry 0` once per provider.
