# Named Refresh Storage

## Selection and configuration

Load an external refresh module and declare `token refresh store DRIVER NAME`
in the global `security` block. Inside each participating portal, select
`store NAME` in its `token refresh` block. The backend's limits and the
portal's normalized `max sessions` and `max rotations` must agree. Configure
[root state](../../configuration-state/SKILL.md) and define the portal’s
identity, signing, public origin and mount.

For driver declarations and compatibility requirements, use the
[SQLite companion guide](https://github.com/greenpau/caddy-security-sqlite/blob/main/USER_GUIDE.md) or
[Consul companions](../../configuration-state/references/consul-companions.md).

The native app field is `refresh_stores` with an inline `driver`. Native
portal JSON selects it with `refresh_tokens.store`. Module body fields
remain literal after Caddyfile lexical expansion. The portal selector
undergoes environment or secret replacement once. An empty or omitted
native selector preserves memory storage. Explicit unknown or disabled
selections fail before opening storage.

## State, generations and ownership

Selected storage requires root [state](../../configuration-state/SKILL.md).
Retain the root state, stable signing keys and durable identities as well as
the selected backend across a complete stop/start. The database alone does not
retain identity policy, implicit in-memory provider identities, pending login
checkpoints, OIDC grants or direct OAuth application sessions. The exclusive
root-state deployment boundary still rejects overlapping persistent reload;
backend storage does not extend root-state ownership across processes.

The app prepares an immutable factory and scalar core descriptor without I/O.
Provisioning validates references, limits and physical file ownership; deferred
Start rechecks the original opening paths before construction. Runtime metadata
must match the frozen descriptor. The root checks readiness without writing a
probe and activates a namespace/generation only after final configuration
normalization and persistent epoch admission. The selected portal remains
unavailable until its one manager is ready; it never falls back to memory.

Same-generation activation preserves completed families and deadlines. A changed
configuration generation atomically retires that namespace's families and spent
hashes across its portals, reclaiming capacity while leaving other namespaces
alone. Each view captures its generation. Its operations transactionally reject
a retired view before inspecting replay state, purging expiration or deleting
families. The marker is not a replacement for the root's exclusive state lock.
Restoring an earlier configuration does not revive retired credentials.

The root borrows the exact backend and activated views. The app collects optional
closers even from partially failed constructors, sanitizes plugin boundary
errors and closes in reverse order after admitted requests drain and the root
closes. Modules and prepared factories do not own opened handles. Selected external
families are absent from legacy portal-refresh snapshots.

## Migration and recovery

The backend owns schema migration and backups. For SQLite, follow the
[companion guide](https://github.com/greenpau/caddy-security-sqlite/blob/main/USER_GUIDE.md) and stop active users of the database before
operating on the underlying files.

Transaction lock acquisition can wait within the configured timeout. Cancellation
before an attempted commit preserves a healthy handle. A failed attempted commit
has an uncertain outcome: the backend is quarantined, and the request must not
publish staged access, refresh or downstream OIDC credentials. A successfully
committed transaction followed by request cancellation or a late expiry check
is also uncertain to the client, without necessarily poisoning other families.
The core sentinel takes precedence over ordinary denial/cancellation branches.

Do not retry an ambiguous exchange automatically. Keep the original failure
visible, reopen unhealthy storage only after resolving its condition, and require
fresh authentication. Browser recovery and native clients must discard uncertain
continuation state; stateless access tokens retain their own expiry and policy.
The separate [refresh HTTP contract](../../authentication-portal-api/SKILL.md#portal-refresh-transports)
owns request transport and response details.

## Validation surfaces

`TestAppRefreshStore*`, `TestRefreshStoreStorage*` and `TestResolveRuntimeAppConfig`
exercise immutable selection, partial handles, deferred start, filesystem
aliases and drain-before-close. Use the
[SQLite companion developer guide](https://github.com/greenpau/caddy-security-sqlite/blob/main/DEVELOPER.md) for its independent backend and
TLS login, restart, rotation and replay tests.
