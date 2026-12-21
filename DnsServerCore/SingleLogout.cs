// SPDX-License-Identifier: GPL-3.0-or-later
using DnsServerCore.Auth;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace DnsServerCore;

public partial class DnsWebService
{
    static bool IsOidcBrowser(UserSession session) =>
        ScimEnabled && session?.Type == UserSessionType.Standard && session.User?.Type == UserType.RemoteSSO;

    void DropUnlinkedBrowserSessions()
    {
        // Older sessions and sessions restored from disk have no trustworthy grant.
        bool changed = false;
        foreach (var session in _authManager.Sessions.Where(IsOidcBrowser).ToArray())
        {
            if (session.OidcGrant != null) continue;
            _authManager.DeleteSession(session.Token);
            changed = true;
        }
        if (changed) _authManager.SaveConfigFile(true);
    }

    async Task<HttpResponseMessage> PostToRealmAsync(string path, UserSession session, CancellationToken cancellation)
    {
        if (!_authManager.SsoEnabled || _authManager.SsoAuthority?.Scheme != "https" || _ssoHttpClient == null)
            throw new InvalidOperationException("No HTTPS identity provider.");
        var data = new Dictionary<string, string> {
            ["client_id"] = _authManager.SsoClientId,
            ["client_secret"] = _authManager.SsoClientSecret
        };
        if (path == "logout") data["refresh_token"] = session.OidcGrant;
        else
        {
            data["token"] = session.OidcGrant;
            data["token_type_hint"] = "refresh_token";
        }
        using var content = new FormUrlEncodedContent(data);
        var url = _authManager.SsoAuthority.AbsoluteUri.TrimEnd('/') + "/protocol/openid-connect/" + path;
        return await _ssoHttpClient.PostAsync(url, content, cancellation);
    }

    async Task<bool> EndOidcSessionAsync(UserSession session)
    {
        // Delete the local session first. A failure at the issuer cannot undo it.
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            using var result = await PostToRealmAsync("logout", session, limit.Token);
            if (result.IsSuccessStatusCode) return true;
        }
        catch (Exception) { /* Never log grants or provider responses. */ }
        _log.Write("Could not confirm Keycloak sign-out.");
        return false;
    }

    async Task CheckOidcSessionAsync(HttpContext context)
    {
        UserSession session = _authManager.GetSession(GetAuthorizationToken(context.Request));
        if (!IsOidcBrowser(session)) return;
        bool active = false;
        if (session.OidcGrant != null && !session.HasExpired() && !session.User.Disabled)
        {
            long now = Environment.TickCount64;
            if (session.OidcChecked != 0 && now - session.OidcChecked < 15000) return;
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            limit.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                using var result = await PostToRealmAsync("token/introspect", session, limit.Token);
                result.EnsureSuccessStatusCode();
                using var doc = JsonDocument.Parse(await result.Content.ReadAsByteArrayAsync(limit.Token));
                var grant = doc.RootElement;
                active = grant.GetProperty("active").GetBoolean() &&
                    grant.GetProperty("client_id").GetString() == _authManager.SsoClientId &&
                    grant.GetProperty("sub").GetString() == session.User.SsoIdentifier &&
                    (!grant.TryGetProperty("sid", out var sid) || sid.GetString() == session.OidcSessionId);
            }
            catch (Exception)
            {
                // Do not permit access or erase a session on a transient IdP failure.
                throw new DnsWebServiceException("Keycloak session check unavailable.");
            }
            if (active) session.OidcChecked = now;
        }
        if (!active)
        {
            _authManager.DeleteSession(session.Token);
            _authManager.SaveConfigFile();
            throw new InvalidTokenWebServiceException("Keycloak session expired.");
        }
    }

    // Runs only on the private provisioning listener. This endpoint authenticates
    // the issuer's signed logout event independently of SCIM bearer credentials.
    async Task BackchannelLogoutAsync(HttpContext context)
    {
        var request = context.Request;
        var response = context.Response;
        if (!HttpMethods.IsPost(request.Method) || request.ContentType?.Split(';')[0] != "application/x-www-form-urlencoded")
        {
            response.StatusCode = 400;
            return;
        }
        try
        {
            var token = (await request.ReadFormAsync(context.RequestAborted))["logout_token"];
            if (token.Count != 1 || string.IsNullOrEmpty(token[0]) || token[0].Length > 16384)
                throw new SecurityTokenException();
            var options = _webService.Services.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>()
                .Get(OpenIdConnectDefaults.AuthenticationScheme);
            var discovery = await options.ConfigurationManager.GetConfigurationAsync(context.RequestAborted);
            var issuer = _authManager.SsoAuthority.AbsoluteUri.TrimEnd('/');
            if (!_authManager.SsoEnabled || _authManager.SsoAuthority.Scheme != "https" || discovery.Issuer != issuer)
                throw new SecurityTokenException();
            var validated = await new JsonWebTokenHandler().ValidateTokenAsync(token[0], new TokenValidationParameters
            {
                RequireSignedTokens = true, ValidateIssuerSigningKey = true, IssuerSigningKeys = discovery.SigningKeys,
                ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 },
                ValidateIssuer = true, ValidIssuer = issuer, ValidateAudience = true, ValidAudience = _authManager.SsoClientId,
                IgnoreTrailingSlashWhenValidatingAudience = false, ValidateLifetime = true, RequireExpirationTime = false,
                ClockSkew = TimeSpan.FromSeconds(30)
            });
            if (!validated.IsValid || validated.SecurityToken is not JsonWebToken jwt)
                throw new SecurityTokenException();
            using var doc = JsonDocument.Parse(Base64UrlEncoder.DecodeBytes(jwt.EncodedPayload));
            var claims = doc.RootElement;
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            long issued = claims.GetProperty("iat").GetInt64();
            string sid = claims.GetProperty("sid").GetString();
            if (issued < now - 120 || issued > now + 30 || string.IsNullOrWhiteSpace(sid) ||
                string.IsNullOrWhiteSpace(jwt.Id) || claims.TryGetProperty("nonce", out _) ||
                claims.GetProperty("events").GetProperty("http://schemas.openid.net/event/backchannel-logout").ValueKind != JsonValueKind.Object)
                throw new SecurityTokenException();

            // Repeated delivery is idempotent. Never revoke another device of the same user.
            await _scimLock.WaitAsync(context.RequestAborted);
            try
            {
                bool changed = false;
                foreach (var session in _authManager.Sessions.Where(IsOidcBrowser).ToArray())
                {
                    if (session.OidcSessionId != sid || (!string.IsNullOrEmpty(jwt.Subject) &&
                        session.User.SsoIdentifier != jwt.Subject)) continue;
                    _authManager.DeleteSession(session.Token);
                    changed = true;
                }
                if (changed)
                {
                    _authManager.SaveConfigFile();
                    _log.Write("Keycloak backchannel sign-out applied.");
                }
            }
            finally { _scimLock.Release(); }
            response.StatusCode = 200;
        }
        catch (Exception)
        {
            response.StatusCode = 400;
            _log.Write("Keycloak backchannel sign-out rejected.");
        }
    }
}
