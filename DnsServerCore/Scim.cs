// SPDX-License-Identifier: GPL-3.0-or-later
// Native, single-realm SCIM subset for the Keycloak outbound provider.
using DnsServerCore.Auth;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace DnsServerCore;

public partial class DnsWebService
{
    const string ScimName = "technitium-admins";
    const string Core = "urn:ietf:params:scim:schemas:core:2.0:";
    const string Message = "urn:ietf:params:scim:api:messages:2.0:";
    static readonly string ScimGroup = Environment.GetEnvironmentVariable("TECHNITIUM_SCIM_GROUP");
    static readonly string ScimToken = Environment.GetEnvironmentVariable("TECHNITIUM_SCIM_TOKEN");
    static bool ScimEnabled => ScimGroup != null || ScimToken != null;
    readonly SemaphoreSlim _scimLock = new(1);
    WebApplication _scimServer;
    Group Administrators => _authManager.GetGroup(Group.ADMINISTRATORS);

    static bool ScimId(string id) => Guid.TryParseExact(id, "D", out Guid parsed) && parsed.ToString() == id;
    // Only Keycloak UUID subjects on native RemoteSSO users. Local, LDAP and
    // cluster accounts cannot be adopted via a matching name or email.
    IEnumerable<User> ScimUsers => _authManager.Users.Where(u => u.Type == UserType.RemoteSSO && ScimId(u.SsoIdentifier));

    async Task FinalizeProvisionedLoginAsync(HttpContext context, ClaimsPrincipal principal, string grant, string idToken)
    {
        if (!ScimEnabled)
        {
            await _authApi.SsoLoginFinalizeAsync(context, principal);
            return;
        }

        await _scimLock.WaitAsync(context.RequestAborted);
        try
        {
            string subject = principal.FindFirst("sub")?.Value ?? principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
            User user = ScimUsers.FirstOrDefault(u => u.SsoIdentifier == subject);
            if (user == null || user.Disabled || !user.IsMemberOfGroup(Administrators) ||
                !principal.HasClaim("groups", "/" + ScimName))
            {
                context.Response.Redirect("/#error=DNS%20administrator%20access%20required.");
                return;
            }
            // ID token signature, issuer, nonce and audience have been validated by ASP.NET.
            var id = new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(idToken);
            if (string.IsNullOrEmpty(grant) || id.Subject != subject ||
                !id.TryGetPayloadValue("sid", out string sid) || string.IsNullOrWhiteSpace(sid))
            {
                context.Response.Redirect("/#error=Missing%20Keycloak%20session.");
                return;
            }
            await _authApi.SsoLoginFinalizeAsync(context, principal, sid, grant);
        }
        finally { _scimLock.Release(); }
    }

    async Task StartScimAsync()
    {
        // Keep authoritative DNS independent from provisioning availability.
        try
        {
            if (!ScimId(ScimGroup) || ScimToken == null || ScimToken.Length < 40)
                throw new InvalidOperationException("Invalid SCIM configuration.");
            var builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(o => {
                o.AddServerHeader = false;
                o.Limits.MaxRequestBodySize = 131072;
                o.ListenAnyIP(8789);
            });
            var app = builder.Build();
            var expected = Encoding.UTF8.GetBytes("Bearer " + ScimToken);
            app.Run(async context => {
                var request = context.Request;
                var response = context.Response;
                response.Headers.CacheControl = "no-store";
                if (request.Path == "/oidc/backchannel-logout")
                {
                    await BackchannelLogoutAsync(context);
                    return;
                }
                response.ContentType = "application/scim+json";
                try
                {
                    Require(CryptographicOperations.FixedTimeEquals(expected, Encoding.UTF8.GetBytes(request.Headers.Authorization.ToString())), 401);
                    string[] path = request.Path.Value.Split('/');
                    Require(path.Length is 4 or 5 && path[1] == "scim" && path[2] == "v2", 404);
                    JsonObject body = null;
                    if (request.Method is "POST" or "PUT" or "PATCH")
                    {
                        Require(request.ContentType?.Split(';')[0] is "application/scim+json" or "application/json", 415);
                        body = (await JsonNode.ParseAsync(request.Body, cancellationToken: context.RequestAborted))?.AsObject();
                        Require(body != null);
                    }
                    await _scimLock.WaitAsync(context.RequestAborted);
                    object result;
                    try
                    {
                        result = ScimRequest(path[3], path.Length == 5 ? path[4] : null, request, body);
                        if (request.Method != "GET") _authManager.SaveConfigFile(true);
                    }
                    finally { _scimLock.Release(); }
                    if (result == null) response.StatusCode = 204;
                    else
                    {
                        if (request.Method == "POST") response.StatusCode = 201;
                        await JsonSerializer.SerializeAsync(response.Body, result);
                    }
                }
                catch (Exception ex) when (!response.HasStarted)
                {
                    int status = ex switch {
                        ScimException e => e.Status,
                        BadHttpRequestException e => e.StatusCode,
                        JsonException or ArgumentException or InvalidOperationException or FormatException => 400,
                        _ => 500
                    };
                    response.StatusCode = status;
                    await JsonSerializer.SerializeAsync(response.Body, new {schemas = new[]{Message+"Error"}, status=status.ToString()});
                }
            });
            await app.StartAsync();
            _scimServer = app;
        }
        catch (Exception ex) { _log.Write("SCIM listener unavailable: " + ex.GetType().Name); }
    }

    sealed class ScimException(int status) : Exception { public int Status { get; } = status; }
    static void Require(bool ok, int status = 400)
    {
        if (!ok) throw new ScimException(status);
    }

    static object ScimUser(User u) => new {
        schemas = new[]{Core + "User"}, id = u.SsoIdentifier, externalId = u.SsoIdentifier,
        userName = u.Username, displayName = u.DisplayName, active = !u.Disabled
    };
    object AdminGroup() => new {
        schemas = new[]{Core + "Group"}, id = ScimGroup, externalId = ScimGroup, displayName = ScimName,
        members = ScimUsers.Where(u => u.IsMemberOfGroup(Administrators)).Select(u => new {value=u.SsoIdentifier}).ToArray()
    };

    object ScimRequest(string kind, string id, HttpRequest request, JsonObject body)
    {
        string method = request.Method;
        if (kind == "ServiceProviderConfig" && method == "GET" && id == null)
            return new {schemas=new[]{Core+"ServiceProviderConfig"}, patch=new {supported=true},
                filter=new {supported=true,maxResults=255}, bulk=new {supported=false,maxOperations=0,maxPayloadSize=0},
                changePassword=new {supported=false}, sort=new {supported=false}, etag=new {supported=false},
                authenticationSchemes=new[]{new {type="oauthbearertoken",name="Bearer",description="Keycloak outbound"}}};
        Require(kind is "Users" or "Groups",404);
        bool users = kind == "Users";
        User current = id == null ? null : ScimUsers.SingleOrDefault(u=>u.SsoIdentifier==id);
        if (id != null) Require(users ? current != null : id == ScimGroup,404);
        if (method == "GET")
        {
            if (id != null) return users ? ScimUser(current) : AdminGroup();
            string filter = request.Query["filter"];
            string key = null, value = null;
            if (!string.IsNullOrWhiteSpace(filter))
            {
                string[] f = filter.Split(" eq ",2);
                Require(f.Length==2 && (f[0]=="externalId" || f[0]==(users?"userName":"displayName")));
                key=f[0];
                value=JsonSerializer.Deserialize<string>(f[1]);
                Require(!string.IsNullOrWhiteSpace(value));
            }
            bool Matches(string subject,string name) => key == null || (key=="externalId" ? subject==value :
                string.Equals(name,value,StringComparison.OrdinalIgnoreCase));
            object[] all = users ? ScimUsers.Where(u=>Matches(u.SsoIdentifier,u.Username)).OrderBy(u=>u.SsoIdentifier).Select(ScimUser).ToArray()
                : Matches(ScimGroup,ScimName) ? [AdminGroup()] : [];
            int start = int.TryParse(request.Query["startIndex"],out int i) ? Math.Max(i,1) : 1;
            int count = int.TryParse(request.Query["count"],out int n) ? Math.Clamp(n,0,255) : 255;
            object[] rows=all.Skip(start-1).Take(count).ToArray();
            return new {schemas=new[]{Message+"ListResponse"},totalResults=all.Length,startIndex=start,itemsPerPage=rows.Length,Resources=rows};
        }
        Require(id == null ? method=="POST" : method is "PUT" or "PATCH" or "DELETE",405);
        if (!users) return UpdateAdminGroup(method,body);
        if (method=="DELETE")
        {
            _authManager.DeleteUser(current.Username);
            return null;
        }
        string subject = id ?? (string)body["externalId"];
        Require(ScimId(subject) && subject != ScimGroup);
        string name = current?.Username, display = current?.DisplayName;
        bool active = current == null || !current.Disabled;
        void Set(string field,JsonNode val)
        {
            switch (field)
            {
                case "externalId": Require((string)val == subject,409); break;
                case "userName": name=(string)val; break;
                case "active": active=(bool)val; break;
                case "displayName": display=(string)val; break;
                // Keycloak's outbound PATCH sends profile attributes. Technitium
                // refreshes the display name from the signed OIDC identity.
                case "name": case "name.givenName": case "name.familyName":
                case "emails": case "emails[primary eq true].value": case "schemas": break;
                default: throw new ScimException(400);
            }
        }
        if (method=="PATCH")
        {
            Require(body["Operations"] is JsonArray {Count:>0});
            foreach (JsonNode op in body["Operations"].AsArray())
            {
                Require(op is JsonObject && ((string)op["op"])?.ToLowerInvariant() is "replace" or "add");
                if (op["path"]==null)
                {
                    Require(op["value"] is JsonObject);
                    foreach(var entry in op["value"].AsObject()) Set(entry.Key,entry.Value);
                }
                else Set((string)op["path"],op["value"]);
            }
        }
        else foreach(var entry in body) Set(entry.Key,entry.Value);
        Require(User.IsUsernameValid(name) && (display?.Length ?? 0)<=255);
        User other=_authManager.GetUser(name);
        Require(other==null || other==current,409);
        if (current==null)
        {
            Require(_authManager.GetSsoUser(subject)==null,409);
            current=_authManager.CreateSsoUser(display,name,subject);
        }
        else if (!name.Equals(current.Username,StringComparison.OrdinalIgnoreCase))
            _authManager.ChangeUsername(current,name);
        current.DisplayName=display;
        current.Disabled=!active;
        if (!active) SetMembership(current,false);
        return ScimUser(current);
    }

    void SetMembership(User u,bool grant)
    {
        var everyone = _authManager.GetGroup(Group.EVERYONE);
        var groups = new Dictionary<string,Group> {[everyone.Name.ToLowerInvariant()]=everyone};
        if (grant) groups[Administrators.Name.ToLowerInvariant()]=Administrators;
        u.SyncGroups(groups);
        if (!grant)
            foreach (UserSession s in _authManager.GetSessions(u)) _authManager.DeleteSession(s.Token);
    }

    object UpdateAdminGroup(string method,JsonObject body)
    {
        Require(method != "POST",409); // The single mapped group is pinned at startup.
        var users=ScimUsers.ToDictionary(u=>u.SsoIdentifier);
        var members=users.Values.Where(u=>u.IsMemberOfGroup(Administrators)).Select(u=>u.SsoIdentifier).ToHashSet();
        void Change(string op,string path,JsonNode value)
        {
            Require(op is "add" or "replace" or "remove");
            if (path=="displayName") {Require((string)value==ScimName,409);return;}
            if (path=="externalId") {Require((string)value==ScimGroup,409);return;}
            const string prefix="members[value eq \"";
            if (op=="remove" && path!=null && path.StartsWith(prefix) && path.EndsWith("\"]"))
            {
                string id=path[prefix.Length..^2];
                Require(ScimId(id));
                members.Remove(id);
                return;
            }
            Require(path=="members");
            if (op=="replace" || (op=="remove" && value==null)) members.Clear();
            if (op=="remove" && value==null) return;
            Require(value is JsonArray);
            foreach (var item in value.AsArray())
            {
                Require(item is JsonObject);
                string id=(string)item["value"];
                Require(ScimId(id) && users.ContainsKey(id));
                if (op=="remove") members.Remove(id);
                else { Require(!users[id].Disabled,409); members.Add(id); }
            }
        }
        if (method=="DELETE") members.Clear();
        else if (method=="PUT")
        {
            Require((string)body["displayName"]==ScimName && (string)body["externalId"]==ScimGroup,409);
            Change("replace","members",body["members"] ?? new JsonArray());
        }
        else
        {
            Require(body["Operations"] is JsonArray {Count:>0});
            foreach (JsonNode op in body["Operations"].AsArray())
            {
                Require(op is JsonObject);
                Change(((string)op["op"])?.ToLowerInvariant(),(string)op["path"],op["value"]);
            }
        }
        foreach (var pair in users) SetMembership(pair.Value,members.Contains(pair.Key));
        return method=="DELETE" ? null : AdminGroup();
    }
}
