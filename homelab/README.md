# Keycloak and native SCIM for Technitium DNS Server 15.6.2

This single-node variant uses the built-in RemoteSSO user store and Administrators
group. It is for a dedicated, single Keycloak issuer with UUID subjects. Start
with no existing RemoteSSO users. Local and LDAP accounts are excluded. The
administrator mapping is intentionally fixed. Keep the native local recovery
login and the web console behind a private HTTPS reverse proxy.

## Build and test

On Linux amd64 with Docker, the .NET 10 SDK, Python 3 and requests, run

```sh
homelab/build.sh dns-scim:test
python3 homelab/test.py dns-scim:test
```

The script takes the matched library binaries from the pinned upstream image.
The test uses a disposable container with loopback-only published ports.
The image includes the patched .NET 10.0.16 runtime and Microsoft.Bcl.Cryptography.

## Configuration

* Set TECHNITIUM_SCIM_GROUP to the immutable Keycloak UUID of the top-level
  technitium-admins group. Set TECHNITIUM_SCIM_TOKEN to a high-entropy bearer
  secret of at least 40 characters. Omit both for upstream mode.
* Allow only Keycloak on TCP 8789. The separate listener is internal HTTP.
  Protect this connection using an isolated pod network or a TLS transport.
  Never publish the port. Its bearer credential controls native administrators.
* Configure outbound SCIM at /scim/v2, filtered to technitium-admins with group
  sync and deactivation. Synchronize users first. The group already exists.
  The API implements the outbound provider subset of Users, Groups, filtering,
  pagination, PATCH, PUT and ServiceProviderConfig. IDs equal externalId UUIDs.
  Profile names refresh at login. Group removal and deactivation revoke native
  sessions including API tokens. Deleting the fixed group clears all memberships.
* Use a confidential OIDC client, authorization code + PKCE S256, exact HTTPS
  callback /sso/callback, scopes openid profile email, and a groups claim with
  full paths on the ID token. Set the group map to /technitium-admins →
  Administrators and leave automatic registration disabled. OIDC uses the
  system resolver in this mode to respect split DNS. The console initiates
  /sso/login automatically. Use /#local=1 for the local recovery form.
* The verified subject, SCIM status, native group membership and current OIDC
  claim must agree. Technitium sessions are separate from the IdP session.
  Reconcile failed provisioning events before relying on removal. Protect
  the native auth configuration and its backups as credentials.
