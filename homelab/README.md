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
  claim must agree. RemoteSSO browser sessions are linked to their Keycloak session.
  Reconcile failed provisioning events before relying on removal. Protect
  the native auth configuration and its backups as credentials.

## Single sign-out

Set the confidential Keycloak client's backchannel logout URL to the internal
listener on port 8789 at /oidc/backchannel-logout. Require session IDs, disable
front-channel logout, and use RS256. Do not route this endpoint on the public
web service. The private listener validates signed logout events with the OIDC
discovery signing keys, issuer, client audience, session ID, time and event
claims. Duplicate delivery only targets the original session.

The DNS console checks Keycloak when a RemoteSSO browser makes an API request,
caching a successful check for up to 15 seconds. Visible tabs probe every 15
seconds and on focus without extending the native idle timer. Signing out in
Technitium deletes the native session and uses the server-held refresh grant
to terminate the same Keycloak session. If the provider is unreachable, the UI
warns that global sign-out could not be confirmed. Browser grants and session
IDs stay in memory. Restarting the DNS process invalidates RemoteSSO browser
sessions. Local recovery sessions, unrelated devices and API tokens are
outside this browser sign-out mechanism.

## CSP build

Build with Python 3 available. The build script runs externalize.py on a
temporary copy of the pinned UI before dotnet publish. It moves literal
styles to external CSS and compiles known event handlers into external JS.
Variable arguments travel as data. The browser never evaluates attributes
as code. The console permits the hash of the bundled Chart.js stylesheet.
The DNS landing page has its own restrictive policy on the DoH listener.
Retest login, dynamic rows, navigation and the chart style hash after any
upstream UI or dependency update.
