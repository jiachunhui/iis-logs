using System.Text.Json;
using System.Text.Json.Serialization;
using IisLogs.Ai;
using IisLogs.Auth;
using IisLogs.Config;
using IisLogs.Export;
using IisLogs.Logs;
using IisLogs.Query;

namespace IisLogs.HttpApi;

public sealed class LoginRequest
{
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
}

public sealed class SetupRequest
{
    public string Username { get; set; } = "admin";
    public string Password { get; set; } = "";
}

public sealed class PasswordRequest
{
    public string OldPassword { get; set; } = "";
    public string NewPassword { get; set; } = "";
    public string? NewUsername { get; set; }
}

public sealed class SettingsUpdate
{
    public ServerConfig? Server { get; set; }
    public List<string>? LogDirs { get; set; }
    public string? IisConfigPath { get; set; }
    public string? TimeZone { get; set; }
    public ExportConfig? Export { get; set; }
    public AiConfig? Ai { get; set; }
    public string? AiApiKey { get; set; }
    public bool ClearAiApiKey { get; set; }
    public QueryConfig? Query { get; set; }
    public GeoConfig? Geo { get; set; }
    public ThreatConfig? Threat { get; set; }
}

public sealed class SettingsDto
{
    public ServerConfig Server { get; set; } = new();
    public List<string> LogDirs { get; set; } = new();
    public string IisConfigPath { get; set; } = "";
    public string TimeZone { get; set; } = "Local";
    public ExportConfig Export { get; set; } = new();
    public AiOptionsDto Ai { get; set; } = new();
    public QueryConfig Query { get; set; } = new();
    public GeoConfig Geo { get; set; } = new();
    public ThreatConfig Threat { get; set; } = new();
    public bool HasAdmin { get; set; }
    public string AdminUsername { get; set; } = "";
    public bool Configured { get; set; }
}

public static class ApiEndpoints
{
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, (DateTime At, AggregateResult Result)> OverviewCache = new();

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static void Map(WebApplication app)
    {
        app.MapGet("/api/health", () => Results.Json(new { status = "ok", version = AppVersion() }, Json));

        // ---------- 认证 ----------
        app.MapPost("/api/auth/login", async (HttpContext ctx, AppState state) =>
        {
            var req = await ReadJson<LoginRequest>(ctx);
            var ip = AuthMiddleware.ClientIp(ctx);
            if (state.Throttle.IsLocked(ip))
                throw new ApiException(429, "登录失败次数过多，请稍后再试");
            var admin = state.Store.GetAdmin();
            if (admin == null)
                throw new ApiException(400, "系统尚未初始化管理员账号，请先在服务器上运行 iis-logs init");
            if (!string.Equals(admin.Username, req.Username.Trim(), StringComparison.OrdinalIgnoreCase)
                || !PasswordHasher.Verify(req.Password ?? "", admin.PasswordHash))
            {
                state.Throttle.RecordFailure(ip);
                state.Store.AddAudit(req.Username, "login-failed", "", ip);
                throw new ApiException(401, "账号或密码错误");
            }
            state.Throttle.Reset(ip);
            var session = state.Sessions.Create(admin.Username);
            var secure = ctx.Request.IsHttps;
            ctx.Response.Cookies.Append(AuthMiddleware.CookieName, session.Token, new CookieOptions
            {
                HttpOnly = true,
                SameSite = SameSiteMode.Strict,
                Secure = secure,
                Path = "/",
                MaxAge = TimeSpan.FromMinutes(Math.Max(1, state.Config.Server.SessionIdleMinutes)),
            });
            state.Store.AddAudit(admin.Username, "login", "", ip);
            return Results.Json(new { username = admin.Username, ok = true }, Json);
        });

        app.MapPost("/api/auth/logout", (HttpContext ctx, AppState state) =>
        {
            var token = ctx.Request.Cookies[AuthMiddleware.CookieName];
            state.Sessions.Remove(token);
            ctx.Response.Cookies.Delete(AuthMiddleware.CookieName);
            return Results.Json(new { ok = true }, Json);
        });

        app.MapGet("/api/auth/me", (HttpContext ctx, AppState state) =>
        {
            var authenticated = AuthMiddleware.IsAuthenticated(ctx, state);
            var s = authenticated ? AuthMiddleware.GetSession(ctx) : null;
            var admin = state.Store.GetAdmin();
            return Results.Json(new
            {
                authenticated = authenticated,
                username = s?.Username,
                needSetup = admin == null,
                canSetup = admin == null && AuthMiddleware.IsLoopback(ctx),
                configured = state.Config.Server.Listen != "127.0.0.1:18080" || state.Config.LogDirs.Count > 0 || state.Config.IisConfigPath.Length > 0 || state.Config.Ai.BaseUrl != "https://api.deepseek.com/v1" || state.Config.Ai.ApiKey.Length > 0 || state.Config.Server.TlsCert.Length > 0,
            }, Json);
        });

        app.MapPost("/api/auth/setup", async (HttpContext ctx, AppState state) =>
        {
            var admin = state.Store.GetAdmin();
            if (admin != null) throw new ApiException(409, "管理员账号已存在");
            if (!AuthMiddleware.IsLoopback(ctx)) throw new ApiException(403, "首次初始化仅允许在本机（127.0.0.1）进行，请登录服务器操作");
            var req = await ReadJson<SetupRequest>(ctx);
            ValidatePassword(req.Password);
            var username = string.IsNullOrWhiteSpace(req.Username) ? "admin" : req.Username.Trim();
            ValidateUsername(username);
            state.Store.SetAdmin(username, PasswordHasher.Hash(req.Password));
            state.Store.AddAudit(username, "setup-admin", "初始化管理员账号", AuthMiddleware.ClientIp(ctx));
            var session = state.Sessions.Create(username);
            ctx.Response.Cookies.Append(AuthMiddleware.CookieName, session.Token, new CookieOptions
            {
                HttpOnly = true, SameSite = SameSiteMode.Strict, Secure = ctx.Request.IsHttps, Path = "/",
                MaxAge = TimeSpan.FromMinutes(Math.Max(1, state.Config.Server.SessionIdleMinutes)),
            });
            return Results.Json(new { ok = true, username }, Json);
        });

        // 以下 API 需要登录
        var api = app.MapGroup("").AddEndpointFilter(async (ctx, next) =>
        {
            var path = ctx.HttpContext.Request.Path.Value ?? "";
            if (path is "/api/auth/login" or "/api/auth/logout" or "/api/auth/me" or "/api/auth/setup")
                return await next(ctx);
            var state = ctx.HttpContext.RequestServices.GetRequiredService<AppState>();
            if (!AuthMiddleware.IsAuthenticated(ctx.HttpContext, state))
                throw new ApiException(401, "未登录或会话已过期");
            return await next(ctx);
        });

        api.MapPost("/api/auth/password", async (HttpContext ctx, AppState state) =>
        {
            var req = await ReadJson<PasswordRequest>(ctx);
            var admin = state.Store.GetAdmin() ?? throw new ApiException(400, "未初始化管理员账号");
            if (!PasswordHasher.Verify(req.OldPassword ?? "", admin.PasswordHash))
                throw new ApiException(400, "原密码不正确");
            ValidatePassword(req.NewPassword);
            var newUsername = string.IsNullOrWhiteSpace(req.NewUsername) ? admin.Username : req.NewUsername.Trim();
            ValidateUsername(newUsername);
            state.Store.SetAdmin(newUsername, PasswordHasher.Hash(req.NewPassword));
            // 使旧会话失效，并为当前请求创建新会话
            state.Sessions.Clear();
            var session = state.Sessions.Create(newUsername);
            ctx.Response.Cookies.Append(AuthMiddleware.CookieName, session.Token, new CookieOptions
            {
                HttpOnly = true, SameSite = SameSiteMode.Strict, Secure = ctx.Request.IsHttps, Path = "/",
                MaxAge = TimeSpan.FromMinutes(Math.Max(1, state.Config.Server.SessionIdleMinutes)),
            });
            state.Store.AddAudit(newUsername, "change-password", newUsername != admin.Username ? $"修改账号：{admin.Username} -> {newUsername}" : "", AuthMiddleware.ClientIp(ctx));
            return Results.Json(new { ok = true, username = newUsername }, Json);
        });

        // ---------- 目录与站点 ----------
        api.MapGet("/api/sites", (AppState state) =>
        {
            var snap = state.Catalog.GetSnapshot();
            return Results.Json(new
            {
                sites = snap.Sites,
                discoveryStatus = snap.DiscoveryStatus,
                refreshedUtc = snap.RefreshedUtc,
                totalFiles = snap.Files.Count,
                totalBytes = snap.Files.Sum(f => f.Size),
            }, Json);
        });

        api.MapPost("/api/catalog/refresh", (HttpContext ctx, AppState state) =>
        {
            var snap = state.Catalog.Refresh(true);
            state.Store.AddAudit(AuthMiddleware.GetUser(ctx), "catalog-refresh", "", AuthMiddleware.ClientIp(ctx));
            return Results.Json(new
            {
                sites = snap.Sites,
                discoveryStatus = snap.DiscoveryStatus,
                refreshedUtc = snap.RefreshedUtc,
                totalFiles = snap.Files.Count,
                totalBytes = snap.Files.Sum(f => f.Size),
            }, Json);
        });

        api.MapPost("/api/overview", async (HttpContext ctx, AppState state) =>
        {
            var req = await ReadJson<QueryRequest>(ctx);
            var tz = TimeZones.Resolve(state.Config.TimeZone);
            if (string.IsNullOrWhiteSpace(req.From))
            {
                // 默认统计今天（按配置时区的自然日）
                var localNow = TimeZoneInfo.ConvertTimeFromUtc(DateTime.UtcNow, tz);
                req.From = localNow.Date.ToString("yyyy-MM-dd HH:mm:ss");
                req.To = localNow.Date.AddDays(1).AddSeconds(-1).ToString("yyyy-MM-dd HH:mm:ss");
            }
            req.Limit = 1;
            req.Cursor = null;

            // 相同条件 30 秒内复用结果，避免来回切页面重复全量扫描；点“刷新”可强制重算
            var force = ctx.Request.Query["refresh"].ToString() == "1";
            var key = $"{req.Site}|{req.From}|{req.To}|{req.Search}|{req.DecodeUrl}|{JsonSerializer.Serialize(req.Filter)}|{state.Config.TimeZone}";
            if (!force && OverviewCache.TryGetValue(key, out var hit) && (DateTime.UtcNow - hit.At).TotalSeconds < 30)
                return Results.Json(hit.Result, Json);

            var agg = await state.Query.AggregateAsync(req, ctx.RequestAborted);
            if (OverviewCache.Count > 64) OverviewCache.Clear();
            OverviewCache[key] = (DateTime.UtcNow, agg);
            return Results.Json(agg, Json);
        });

        // ---------- 查询 ----------
        api.MapGet("/api/fields", () =>
        {
            var fields = FieldCatalog.Fields.Select(f => new { f.Name, f.Label, f.Type, f.Ops }).ToArray();
            return Results.Json(new { fields }, Json);
        });

        api.MapGet("/api/ip/lookup", (string ip, AppState state) =>
        {
            if (string.IsNullOrWhiteSpace(ip)) throw new ApiException(400, "缺少 ip 参数");
            return Results.Json(state.Geo.Lookup(ip), Json);
        });

        api.MapGet("/api/geo/status", (AppState state) => Results.Json(new
        {
            available = state.Geo.Available,
            status = state.Geo.Status,
        }, Json));

        api.MapPost("/api/bots/verify", async (HttpContext ctx, AppState state) =>
        {
            var req = await ReadJson<BotVerifyRequest>(ctx);
            var items = (req.Items ?? new()).Where(i => !string.IsNullOrWhiteSpace(i.Ip)).Take(100).ToList();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted);
            cts.CancelAfter(TimeSpan.FromSeconds(15));
            var results = await Task.WhenAll(items.Select(async i =>
            {
                try { return await IisLogs.Geo.BotVerifier.VerifyAsync(i.Ip!.Trim(), i.Name ?? "", cts.Token); }
                catch { return new IisLogs.Geo.BotVerifyResult(i.Ip ?? "", "", false, false, false, "校验失败"); }
            }));
            return Results.Json(new { results }, Json);
        });

        api.MapPost("/api/query", async (HttpContext ctx, AppState state) =>
        {
            var req = await ReadJson<QueryRequest>(ctx);
            req.Limit = Math.Clamp(req.Limit <= 0 ? 100 : req.Limit, 1, 1000);
            var resp = await state.Query.ExecuteAsync(req, ctx.RequestAborted);
            return Results.Json(resp, Json);
        });

        api.MapPost("/api/query/summary", async (HttpContext ctx, AppState state) =>
        {
            var req = await ReadJson<QueryRequest>(ctx);
            var agg = await state.Query.AggregateAsync(req, ctx.RequestAborted);
            return Results.Json(agg, Json);
        });

        // ---------- 导出 ----------
        api.MapPost("/api/export", async (HttpContext ctx, AppState state, ExportService exports) =>
        {
            var req = await ReadJson<ExportRequest>(ctx);
            var user = AuthMiddleware.GetUser(ctx);
            var job = exports.Start(req, user);
            state.Store.AddAudit(user, "export", $"format={job.Format} maxRows={job.MaxRows}", AuthMiddleware.ClientIp(ctx));
            return Results.Json(job, Json);
        });

        api.MapGet("/api/exports", (ExportService exports) => Results.Json(exports.List(), Json));

        api.MapGet("/api/exports/{id}", (string id, ExportService exports) =>
        {
            var job = exports.Get(id) ?? throw new ApiException(404, "导出任务不存在");
            return Results.Json(job, Json);
        });

        api.MapGet("/api/exports/{id}/download", (string id, ExportService exports) =>
        {
            var job = exports.Get(id) ?? throw new ApiException(404, "导出任务不存在");
            if (job.Status != "done" || !File.Exists(job.FilePath)) throw new ApiException(400, "导出尚未完成");
            var contentType = job.Format == "csv" ? "text/csv; charset=utf-8" : "application/x-ndjson; charset=utf-8";
            var stream = new FileStream(job.FilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 64 * 1024, FileOptions.Asynchronous);
            return Results.File(stream, contentType, job.FileName);
        });

        api.MapPost("/api/exports/{id}/cancel", (string id, ExportService exports) =>
        {
            var ok = exports.Cancel(id);
            return Results.Json(new { ok }, Json);
        });

        api.MapDelete("/api/exports/{id}", (string id, ExportService exports) =>
        {
            exports.Remove(id);
            return Results.Json(new { ok = true }, Json);
        });

        // ---------- 保存的过滤器 ----------
        api.MapGet("/api/filters", (AppState state) => Results.Json(state.Store.ListSavedFilters(), Json));

        api.MapPost("/api/filters", async (HttpContext ctx, AppState state) =>
        {
            var req = await ReadJson<SavedFilterRequest>(ctx);
            if (string.IsNullOrWhiteSpace(req.Name)) throw new ApiException(400, "名称不能为空");
            var id = state.Store.AddSavedFilter(req.Name.Trim(), req.FilterJson ?? "{}", req.Site ?? "");
            return Results.Json(new { id }, Json);
        });

        api.MapDelete("/api/filters/{id:long}", (long id, AppState state) =>
        {
            var ok = state.Store.DeleteSavedFilter(id);
            return Results.Json(new { ok }, Json);
        });

        // ---------- 设置 ----------
        api.MapGet("/api/settings", (AppState state) =>
        {
            var cfg = state.Config;
            var admin = state.Store.GetAdmin();
            return Results.Json(new SettingsDto
            {
                Server = cfg.Server,
                LogDirs = cfg.LogDirs,
                IisConfigPath = cfg.IisConfigPath,
                TimeZone = cfg.TimeZone,
                Export = cfg.Export,
                Ai = state.Ai.GetOptions(),
                Query = cfg.Query,
                Geo = cfg.Geo,
                Threat = cfg.Threat,
                HasAdmin = admin != null,
                AdminUsername = admin?.Username ?? "",
                Configured = true,
            }, Json);
        });

        api.MapPost("/api/settings", async (HttpContext ctx, AppState state) =>
        {
            var req = await ReadJson<SettingsUpdate>(ctx);
            var cfg = state.Config;
            if (req.Server != null)
            {
                var listen = (req.Server.Listen ?? "").Trim();
                if (!IsValidListen(listen)) throw new ApiException(400, "监听地址格式应为 IP:端口，例如 0.0.0.0:18080");
                // 非本机监听必须启用 TLS
                if (!IsLoopbackListen(listen) && string.IsNullOrWhiteSpace(req.Server.TlsCert ?? cfg.Server.TlsCert))
                    throw new ApiException(400, "远程访问必须启用 HTTPS，请先配置 TLS 证书和私钥");
                var certText = (req.Server.TlsCert ?? "").Trim();
                if (certText.Length > 0)
                {
                    try
                    {
                        var cert = Config.TlsCertLoader.Load(certText, req.Server.TlsKey ?? "");
                        if (!cert.HasPrivateKey)
                            throw new ApiException(400, "TLS 证书不包含私钥，请配置包含私钥的 PFX，或同时粘贴证书 PEM 和私钥 PEM");
                    }
                    catch (ApiException) { throw; }
                    catch (Exception ex)
                    {
                        throw new ApiException(400, "TLS 证书无效：" + ex.Message);
                    }
                }
                req.Server.TlsCert = certText;
                req.Server.TlsKey = (req.Server.TlsKey ?? "").Trim();
                cfg.Server = req.Server;
            }
            if (req.LogDirs != null) cfg.LogDirs = req.LogDirs.Where(d => !string.IsNullOrWhiteSpace(d)).Select(d => d.Trim()).ToList();
            if (req.IisConfigPath != null) cfg.IisConfigPath = req.IisConfigPath.Trim();
            if (!string.IsNullOrWhiteSpace(req.TimeZone)) cfg.TimeZone = req.TimeZone.Trim();
            if (req.Export != null) cfg.Export = req.Export;
            if (req.Query != null) cfg.Query = req.Query;
            if (req.Geo != null)
            {
                cfg.Geo = req.Geo;
                state.Geo.Reload();
            }
            if (req.Threat != null)
            {
                var th = req.Threat;
                th.IgnorePaths = (th.IgnorePaths ?? new()).Select(s => s?.Trim() ?? "").Where(s => s.Length > 0).Distinct().ToList();
                th.IgnoreIps = (th.IgnoreIps ?? new()).Select(s => s?.Trim() ?? "").Where(s => s.Length > 0).Distinct().ToList();
                th.IgnoreSites = (th.IgnoreSites ?? new()).Select(s => s?.Trim() ?? "").Where(s => s.Length > 0).Distinct().ToList();
                cfg.Threat = th;
                IisLogs.Geo.ThreatDetector.Configure(th);
                OverviewCache.Clear(); // 威胁判定变了，总览缓存作废
            }
            if (req.Ai != null)
            {
                var ai = req.Ai;
                if (!string.IsNullOrWhiteSpace(ai.BaseUrl))
                {
                    var baseUrl = ai.BaseUrl.Trim();
                    if (!Ai.AiUrlGuard.TryValidate(baseUrl, out var urlError))
                        throw new ApiException(400, urlError);
                    cfg.Ai.BaseUrl = baseUrl;
                }
                if (!string.IsNullOrWhiteSpace(ai.Model)) cfg.Ai.Model = ai.Model.Trim();
                if (!string.IsNullOrWhiteSpace(ai.ApiKeyEnv)) cfg.Ai.ApiKeyEnv = ai.ApiKeyEnv.Trim();
                if (ai.TimeoutSeconds > 0) cfg.Ai.TimeoutSeconds = Math.Clamp(ai.TimeoutSeconds, 5, 600);
                if (ai.MaxTokens > 0) cfg.Ai.MaxTokens = Math.Clamp(ai.MaxTokens, 64, 32000);
                if (ai.SampleRows > 0) cfg.Ai.SampleRows = Math.Clamp(ai.SampleRows, 1, 300);
                if (req.ClearAiApiKey) cfg.Ai.ApiKey = "";
                else if (!string.IsNullOrWhiteSpace(req.AiApiKey)) cfg.Ai.ApiKey = req.AiApiKey.Trim();
            }
            ConfigLoader.Normalize(cfg);
            ConfigLoader.Save(cfg);
            state.Config = cfg;
            state.Catalog.Refresh(true);
            var user = AuthMiddleware.GetUser(ctx);
            state.Store.AddAudit(user, "settings-update", "更新系统设置", AuthMiddleware.ClientIp(ctx));
            return Results.Json(new { ok = true }, Json);
        });

        // ---------- AI ----------
        api.MapGet("/api/ai/options", (AppState state) => Results.Json(state.Ai.GetOptions(), Json));

        api.MapPost("/api/ai/test", async (HttpContext ctx, AppState state) =>
        {
            var r = await state.Ai.TestAsync(ctx.RequestAborted);
            return Results.Json(r, Json);
        });

        api.MapPost("/api/ai/preview", async (HttpContext ctx, AppState state) =>
        {
            var req = await ReadJson<AiAnalyzeRequest>(ctx);
            var r = await state.Ai.BuildPreviewAsync(req, ctx.RequestAborted);
            return Results.Json(r, Json);
        });

        api.MapPost("/api/ai/analyze", async (HttpContext ctx, AppState state) =>
        {
            var req = await ReadJson<AiAnalyzeRequest>(ctx);
            var user = AuthMiddleware.GetUser(ctx);
            state.Store.AddAudit(user, "ai-analyze", $"mask={req.Mask} question={Truncate(req.Question, 100)}", AuthMiddleware.ClientIp(ctx));
            if (!req.Stream)
            {
                var text = await state.Ai.AnalyzeOnceAsync(req, ctx.RequestAborted);
                return Results.Json(new { content = text }, Json);
            }
            ctx.Response.Headers.ContentType = "text/event-stream; charset=utf-8";
            ctx.Response.Headers.CacheControl = "no-cache";
            ctx.Response.Headers["X-Accel-Buffering"] = "no";
            try
            {
                await foreach (var chunk in state.Ai.AnalyzeStreamAsync(req, ctx.RequestAborted))
                {
                    await ctx.Response.WriteAsync(chunk, ctx.RequestAborted);
                    await ctx.Response.Body.FlushAsync(ctx.RequestAborted);
                }
            }
            catch (Exception ex) when (!ctx.RequestAborted.IsCancellationRequested)
            {
                var json = JsonSerializer.Serialize(new { type = "error", message = ex.Message });
                await ctx.Response.WriteAsync("data: " + json + "\n\n");
                await ctx.Response.Body.FlushAsync();
            }
            return Results.Empty;
        });

        api.MapPost("/api/ai/filter", async (HttpContext ctx, AppState state) =>
        {
            var req = await ReadJson<AiFilterRequest>(ctx);
            var text = await state.Ai.GenerateFilterAsync(req.Question ?? "", ctx.RequestAborted);
            return Results.Json(new { text }, Json);
        });

        // ---------- 审计 ----------
        api.MapGet("/api/audit", (HttpContext ctx, AppState state, int? limit) =>
        {
            if (!AuthMiddleware.IsLoopback(ctx)) throw new ApiException(403, "审计日志仅允许本机查看");
            return Results.Json(state.Store.ListAudit(limit ?? 100), Json);
        });
    }

    public sealed class SavedFilterRequest
    {
        public string Name { get; set; } = "";
        public string? FilterJson { get; set; }
        public string? Site { get; set; }
    }

    public sealed class AiFilterRequest
    {
        public string? Question { get; set; }
    }

    public sealed class BotVerifyRequest
    {
        public List<BotVerifyItem>? Items { get; set; }
    }

    public sealed class BotVerifyItem
    {
        public string? Ip { get; set; }
        public string? Name { get; set; }
    }

    public static async Task<T> ReadJson<T>(HttpContext ctx) where T : new()
    {
        try
        {
            var opts = new JsonSerializerOptions(JsonSerializerDefaults.Web) { PropertyNameCaseInsensitive = true };
            var result = await JsonSerializer.DeserializeAsync<T>(ctx.Request.Body, opts, ctx.RequestAborted);
            return result ?? new T();
        }
        catch (JsonException)
        {
            throw new ApiException(400, "请求 JSON 格式错误");
        }
    }

    private static void ValidatePassword(string? pwd)
    {
        if (string.IsNullOrEmpty(pwd) || pwd.Length < 8) throw new ApiException(400, "密码长度至少 8 位");
        if (pwd.Length > 128) throw new ApiException(400, "密码过长");
    }

    private static void ValidateUsername(string? username)
    {
        var u = (username ?? "").Trim();
        if (u.Length < 2 || u.Length > 32) throw new ApiException(400, "账号长度应为 2~32 位");
        if (!System.Text.RegularExpressions.Regex.IsMatch(u, @"^[A-Za-z0-9_.@-]+$"))
            throw new ApiException(400, "账号只能包含字母、数字、下划线、点、@ 和短横线");
    }

    public static bool IsValidListen(string listen)
    {
        var idx = listen.LastIndexOf(':');
        if (idx <= 0 || idx == listen.Length - 1) return false;
        var ip = listen[..idx].Trim('[', ']');
        if (!System.Net.IPAddress.TryParse(ip, out _)) return false;
        return int.TryParse(listen[(idx + 1)..], out var port) && port is > 0 and < 65536;
    }

    public static bool IsLoopbackListen(string listen)
    {
        var idx = listen.LastIndexOf(':');
        if (idx <= 0) return false;
        var ip = listen[..idx].Trim('[', ']');
        return System.Net.IPAddress.TryParse(ip, out var addr) && System.Net.IPAddress.IsLoopback(addr);
    }

    private static string AppVersion()
    {
        var asm = typeof(ApiEndpoints).Assembly;
        var info = asm.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .OfType<System.Reflection.AssemblyInformationalVersionAttribute>()
            .FirstOrDefault()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(info))
        {
            var cut = info.IndexOf('+');
            return cut > 0 ? info[..cut] : info;
        }
        return asm.GetName().Version?.ToString(3) ?? "1.0.0";
    }

    private static string Truncate(string? s, int max) => s == null ? "" : (s.Length <= max ? s : s[..max] + "...");
}
