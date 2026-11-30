# Optional API-key authentication

The SQLite module and `security api-key` commands are distributed by the
[SQLite companion](https://github.com/greenpau/caddy-security-sqlite/blob/main/USER_GUIDE.md). The host policy continues to select the adapter
by exact name and realm.

## Request behavior

Clients send `X-Api-Key` and `X-Auth-Realm: staff` over trusted TLS. Existing
`with api key header name` and `with auth realm header name` directives change
those header names. `enable strip token` removes the accepted credential from
its actual header before downstream handling. Caddy clones the original request
before handlers run, so stripping cannot redact host logs. Configure the shown
header deletion filters on both global diagnostic and site access log encoders;
add every custom API-key header name using its canonical HTTP spelling.
The default Caddy credential redaction does not include arbitrary API-key headers.
In particular, debug error logging of wrong realms, unavailable storage or revoked
keys can expose them without these filters. AuthCrunch component skip rules do
not affect Caddy's HTTP error logger. The filters preserve denial status and
diagnostics while removing only credential header fields.

API keys are considered after normal token sources fail. Successful verification
supplies the provisioned subject, email and roles, with origin set to the bound
realm and `amr` containing `api_key`. Existing ACLs still decide access: a valid
key with insufficient roles is denied. This module does not authenticate
passwords, enroll local users, or issue portal login/refresh sessions.

Every lookup reads current storage with the protected request context; credential
result caches are bypassed. Revoking a previously accepted key affects the next
lookup across all policies, without reload. Already admitted requests continue.
Wrong realms, malformed, expired or revoked keys and storage failures deny access;
failed Basic/API-key authentication returns `401`, and ACL denial returns `403`.
Use `disable auth redirect` for API clients that must receive an error when no
credential is supplied. Storage failure never reuses a previous successful result.
