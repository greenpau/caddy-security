# Shared pending OAuth login storage

Use this for upstream OAuth login callbacks that may reach another Caddy
process. The [SQLite companion](https://github.com/greenpau/caddy-security-sqlite/blob/main/USER_GUIDE.md)
shares one local database. The [Consul adapter](consul-login-storage.md) shares pending transactions across hosts
through Caddy's configured `pteich/caddy-tlsconsul` client. The app supplies named public `oauth.LoginStore` handles through
`ServerOptions.OAuthLoginStores`; providers retain ownership of authentication,
PKCE, nonce, browser binding, exact callback and destination validation.

## Declaration and selection

```caddyfile
security {
	oauth login store sqlite shared {
		path /private/auth/oauth-logins.db
		timeout 1s
		capacity 10000
	}

	oauth identity provider upstream {
		realm upstream
		driver generic
		client_id {env.OAUTH_CLIENT_ID}
		client_secret {env.OAUTH_CLIENT_SECRET}
		base_auth_url https://issuer.example.test
		login store shared namespace deployment-a
	}
}
```

This fragment uses the SQLite companion. Configure the provider's actual issuer/discovery trust and
portal routes under the [shared parser contract](shared-parser.md). Header form
is exactly `oauth login store DRIVER NAME`. Consul has its own optional flat
block and defaults documented in the linked adapter reference. The SQLite flat block requires
`path VALUE` and accepts optional `timeout VALUE` and `capacity COUNT`, each once.
The complete encoded body delegates to the public SQLite parser. Empty/unknown
settings, nested blocks, duplicate fields and surplus arguments fail adaptation.
Names are exact, nonempty identifiers; duplicate backend names fail provisioning.

The native app field is `apps.security.oauth_login_stores`, an array of entries:

```json
{"driver":"sqlite","name":"shared","path":"/private/auth/oauth-logins.db","timeout":"1s","capacity":10000}
```

The provider retains its existing `params.login_store` object with `name` and
`namespace`. Omission selects private memory. Present null, empty, partial,
unknown or malformed references fail; no fallback replaces an explicit selection.
Preflight inspects every retained OAuth provider, including an unselected one,
before any backend factory. A Caddyfile `disabled` declaration is omitted by its
existing parser. Declared unused backends are still validated and constructed.

Backend fields are literal, apart from Caddy's lexical `{$ENV}` expansion.
Provider selector arguments support their existing runtime replacements and
secret lookups. Resolve them once, preserve exact values, and reject invalid
UTF-8 before JSON encoding can repair it. Do not rewrite a supplied namespace.

## Namespace and lifecycle

The provider derives the effective namespace from the configured deployment
namespace and its complete normalized configuration. Peers need identical
provider names, credentials, trust/compatibility settings, attachment selection
and configured path/array values. Equivalent key bytes at different configured
paths may still isolate transactions. Discovery does not replace this binding.
The host does not derive, expose or shorten the provider's namespace digest.

Each app construction owns a fresh client. Pure adaptation/preparation opens no
database; persistent apps defer factories to `Start`. Factories capture immutable
normalized configuration rather than rereading exported module fields. Runtime
metadata must match the prepared binding and attest readiness before publication.
Failure unwinds partial handles; retirement drains requests, closes the root,
then closes borrowed clients once in reverse acquisition order. Closing one
client does not purge shared pending work or close another client's connection.

Pending evidence survives closing/reopening clients only until its own deadline;
offline time counts. Wrong browser/callback bindings do not consume a legitimate
transaction. Claim is atomic, and successful completion is single-use. An
acknowledged cancellation can remove claimed work, preventing final credential
issuance. Backend errors do not confirm a transaction outcome: do not retry an
uncertain operation automatically or publish tentative results. Start a fresh
login when the previous attempt cannot safely complete.

## Storage and deployment boundaries

Keep a file-backed pending-login namespace separate from other Caddy files,
reserved sidecars, and state directories. Its adapter owns capacity and private
payload storage. Follow the [SQLite companion guide](https://github.com/greenpau/caddy-security-sqlite/blob/main/USER_GUIDE.md) for local SQLite,
or the [Consul adapter](consul-login-storage.md) for shared Caddy storage.
Completed portal sessions, refresh families, OP sessions and direct-policy
OAuth use separate owners and lifecycle.

## Validation owners

The [test surfaces](../../testing-and-ci/references/test-surfaces.md#shared-upstream-oauth-transactions)
map module/parser/reference, storage/lifecycle and real two-process Caddy tests.
The real-process fixture verifies both TLS hops, nested/root portal mounts,
independent JWT verification and peer authorization, wrong/duplicate callbacks,
single-use concurrency, graceful close/restart, failed candidates, isolation,
capacity and cancellation. Public backend/root tests own detailed expiry,
record-growth, context and transaction-error matrices. Neither lower-level tests
nor a host callback alone establish full portal high availability.

The TLS negative control requires a certificate-verification error from each
untrusted `/ready` probe. A timeout, connection failure or unrelated TLS error
remains a failure; retain its endpoint index and transport cause. These fixed
probes contain no login credentials. Repeated focused passes do not erase a
failed full run or explain an intermittent failure.
