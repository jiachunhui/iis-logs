using System.Net;
using System.Security.Cryptography;
using System.Text;
using IisLogs.Auth;
using IisLogs.Config;
using IisLogs.Store;
using IisLogs.Logs;
using IisLogs.Query;
using IisLogs.Ai;
using IisLogs.Export;

namespace IisLogs.HttpApi;

public class AppState
{
    public AppConfig Config { get; set; }
    public Store.Store Store { get; }
    public SessionStore Sessions { get; }
    public LoginThrottle Throttle { get; } = new();
    public CatalogService Catalog { get; set; } = null!;
    public QueryService Query { get; set; } = null!;
    public Geo.IpGeoService Geo { get; set; } = null!;
    public AiService Ai { get; set; } = null!;
    public ExportService Export { get; set; } = null!;
    public DateTime StartedUtc { get; } = DateTime.UtcNow;

    public AppState(AppConfig config, Store.Store store)
    {
        Config = config;
        Store = store;
        Sessions = new SessionStore(TimeSpan.FromMinutes(Math.Max(1, config.Server.SessionIdleMinutes)));
    }
}

public sealed class ApiException : Exception
{
    public int StatusCode { get; }
    public ApiException(int statusCode, string message) : base(message) { StatusCode = statusCode; }
}

public static class AuthMiddleware
{
    public const string CookieName = "iislogs_session";

    public static bool IsAuthenticated(HttpContext ctx, AppState state)
    {
        if (ctx.Items.TryGetValue("session", out var s) && s is SessionInfo) return true;
        var token = ctx.Request.Cookies[CookieName];
        var info = state.Sessions.Get(token);
        if (info != null)
        {
            ctx.Items["session"] = info;
            return true;
        }
        // 可选：API 调用方使用 Bearer 会话令牌
        var auth = ctx.Request.Headers.Authorization.ToString();
        if (auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            var bt = auth[7..].Trim();
            var bi = state.Sessions.Get(bt);
            if (bi != null)
            {
                ctx.Items["session"] = bi;
                return true;
            }
        }
        return false;
    }

    public static SessionInfo? GetSession(HttpContext ctx) => ctx.Items["session"] as SessionInfo;

    public static string GetUser(HttpContext ctx) => GetSession(ctx)?.Username ?? "";

    public static string ClientIp(HttpContext ctx)
    {
        var ip = ctx.Connection.RemoteIpAddress;
        if (ip == null) return "";
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return ip.ToString();
    }

    public static bool IsLoopback(HttpContext ctx)
    {
        var ip = ctx.Connection.RemoteIpAddress;
        return ip != null && IPAddress.IsLoopback(ip);
    }
}
