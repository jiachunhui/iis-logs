using System.Net;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using IisLogs.Ai;
using IisLogs.Config;
using IisLogs.Export;
using IisLogs.HttpApi;
using IisLogs.Logs;
using IisLogs.Query;
using IisLogs.Store;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Logging.EventLog;

namespace IisLogs;

public static class Program
{
    public static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] is "--version" or "-v" or "--help" or "-h")
        {
            var cmd = args[0] is "--version" or "-v" ? "version" : "help";
            return Cli.Run(new[] { cmd });
        }
        if (args.Length > 0 && !args[0].StartsWith('-') && args[0] != "run")
        {
            return Cli.Run(args);
        }

        string? home = null, configFile = null;
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i] == "--home") home = args[i + 1];
            if (args[i] == "--config") configFile = args[i + 1];
        }
        AppPaths.Init(home, configFile);
        try
        {
            return RunServer(args);
        }
        catch (Exception ex)
        {
            LogStartup($"启动失败：{ex}");
            Console.Error.WriteLine("[错误] 启动失败：" + ex.Message);
            return 1;
        }
    }

    public static void LogStartup(string message)
    {
        try
        {
            AppPaths.EnsureDirs();
            var path = Path.Combine(AppPaths.DataDir, "startup.log");
            File.AppendAllText(path, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {message}{Environment.NewLine}");
        }
        catch { }
    }

    public static int RunServer(string[] args)
    {
        var cfg = ConfigLoader.Load();
        ConfigLoader.Normalize(cfg);
        AppPaths.EnsureDirs();
        if (!File.Exists(AppPaths.ConfigFile)) ConfigLoader.Save(cfg);
        Geo.ThreatDetector.Configure(cfg.Threat);

        if (!ApiEndpoints.IsLoopbackListen(cfg.Server.Listen) && string.IsNullOrWhiteSpace(cfg.Server.TlsCert))
        {
            Console.Error.WriteLine($"[错误] 当前监听地址 {cfg.Server.Listen} 不是本机地址，但未配置 TLS 证书。");
            Console.Error.WriteLine("       为防止日志和密码明文传输，已拒绝启动。请在 config.yaml 中配置 server.tlsCert 和 server.tlsKey，或改回 127.0.0.1。");
            LogStartup($"拒绝启动：监听 {cfg.Server.Listen} 但未配置 TLS 证书（配置文件 {AppPaths.ConfigFile}）");
            return 2;
        }

        // 启动前先校验证书能否读取，避免服务启动后因证书错误崩溃（Windows 服务表现为“没有及时响应启动”）
        X509Certificate2? tlsCert = null;
        if (!string.IsNullOrWhiteSpace(cfg.Server.TlsCert))
        {
            try
            {
                tlsCert = Config.TlsCertLoader.Load(cfg.Server.TlsCert, cfg.Server.TlsKey);
                if (!tlsCert.HasPrivateKey)
                {
                    Console.Error.WriteLine("[错误] TLS 证书不包含私钥，请配置包含私钥的 PFX 或同时配置 PEM 私钥。");
                    return 2;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[错误] 加载 TLS 证书失败：{ex.Message}");
                Console.Error.WriteLine($"       当前配置 server.tlsCert={DescribeValue(cfg.Server.TlsCert)}, server.tlsKey={DescribeValue(cfg.Server.TlsKey)}");
                Console.Error.WriteLine("       请填写证书/私钥的文件路径（如 C:\\ProgramData\\IISLogs\\cert.pem），或直接粘贴 PEM 文本；修改后重启服务。");
                LogStartup($"加载 TLS 证书失败：{ex.Message}（配置文件 {AppPaths.ConfigFile}）");
                return 2;
            }
        }

        AppPaths.EnsureDirs();
        var store = new Store.Store(AppPaths.DbFile);
        var state = new AppState(cfg, store);
        var catalog = new CatalogService(() => state.Config);
        var geo = new Geo.IpGeoService(() => state.Config);
        var query = new QueryService(catalog, () => state.Config, geo, new FileStatsIndex(Path.Combine(AppPaths.DataDir, "index")));
        state.Catalog = catalog;
        state.Query = query;
        state.Geo = geo;

        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            Args = args,
            ContentRootPath = AppContext.BaseDirectory,
        });

        builder.Host.UseWindowsService(o => o.ServiceName = "IisLogs");
        builder.Logging.ClearProviders();
        builder.Logging.AddConsole();
        if (OperatingSystem.IsWindows())
        {
            builder.Logging.AddEventLog(new EventLogSettings { SourceName = "IisLogs" });
        }

        builder.Services.AddSingleton(state);
        builder.Services.AddSingleton(store);
        builder.Services.AddSingleton(catalog);
        builder.Services.AddSingleton(geo);
        builder.Services.AddSingleton(query);
        builder.Services.AddHttpClient("ai").ConfigurePrimaryHttpMessageHandler(() => new System.Net.Http.SocketsHttpHandler
        {
            AllowAutoRedirect = false, // 防止公网地址 302 跳转到本机/内网（SSRF）
        });
        builder.Services.AddSingleton<AiService>(sp =>
            new AiService(query, () => state.Config, sp.GetRequiredService<IHttpClientFactory>(), geo));
        builder.Services.AddSingleton<ExportService>(sp =>
            new ExportService(query, () => state.Config, sp.GetRequiredService<ILogger<ExportService>>(), geo));

        var (ip, port) = Program.ParseListen(cfg.Server.Listen);
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(ip, port, lo =>
            {
                if (tlsCert != null)
                    lo.UseHttps(tlsCert);
            });
        });

        builder.Services.Configure<JsonOptions>(o =>
        {
            o.SerializerOptions.PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase;
            o.SerializerOptions.DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull;
        });

        var app = builder.Build();
        state.Ai = app.Services.GetRequiredService<AiService>();
        state.Export = app.Services.GetRequiredService<ExportService>();

        app.Use(async (ctx, next) =>
        {
            ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
            ctx.Response.Headers["X-Frame-Options"] = "DENY";
            ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
            ctx.Response.Headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'";
            // 跨站请求防护：修改类 API 必须携带自定义头（跨站表单无法附加）
            if (ctx.Request.Path.StartsWithSegments("/api")
                && ctx.Request.Method is "POST" or "PUT" or "DELETE" or "PATCH"
                && ctx.Request.Headers["X-IISLogs"] != "1")
            {
                ctx.Response.StatusCode = 403;
                ctx.Response.ContentType = "application/json; charset=utf-8";
                await ctx.Response.WriteAsync("{\"error\":\"缺少请求头 X-IISLogs\"}");
                return;
            }
            try
            {
                await next();
            }
            catch (ApiException ex)
            {
                if (!ctx.Response.HasStarted)
                {
                    ctx.Response.StatusCode = ex.StatusCode;
                    ctx.Response.ContentType = "application/json; charset=utf-8";
                    await ctx.Response.WriteAsync(System.Text.Json.JsonSerializer.Serialize(new { error = ex.Message }));
                }
            }
            catch (QueryException ex)
            {
                if (!ctx.Response.HasStarted)
                {
                    ctx.Response.StatusCode = 400;
                    ctx.Response.ContentType = "application/json; charset=utf-8";
                    await ctx.Response.WriteAsync(System.Text.Json.JsonSerializer.Serialize(new { error = ex.Message }));
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex)
            {
                app.Logger.LogError(ex, "请求处理失败 {Path}", ctx.Request.Path);
                if (!ctx.Response.HasStarted)
                {
                    ctx.Response.StatusCode = 500;
                    ctx.Response.ContentType = "application/json; charset=utf-8";
                    await ctx.Response.WriteAsync(System.Text.Json.JsonSerializer.Serialize(new { error = "服务器内部错误：" + ex.Message }));
                }
            }
        });

        ApiEndpoints.Map(app);
        MapStatic(app);

        _ = Task.Run(() => { try { catalog.GetSnapshot(true); } catch { } });

        var scheme = tlsCert != null ? "https" : "http";
        app.Lifetime.ApplicationStarted.Register(() =>
        {
            LogStartup($"已启动：{scheme}://{cfg.Server.Listen}（配置文件 {AppPaths.ConfigFile}）");
        });

        app.Run();
        return 0;
    }

    private static string DescribeValue(string v)
    {
        if (string.IsNullOrWhiteSpace(v)) return "(空)";
        var t = v.Trim();
        return t.Contains("-----BEGIN", StringComparison.Ordinal) ? "(内联 PEM 文本)" : t;
    }

    private static void MapStatic(WebApplication app)
    {
        var provider = FrontendEmbedded.TryCreate();
        if (provider != null)
        {
            app.UseStaticFiles(new StaticFileOptions
            {
                FileProvider = provider,
                RequestPath = "",
                ServeUnknownFileTypes = false,
            });
        }
        else
        {
            var devDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "web", "dist"));
            if (Directory.Exists(devDir))
            {
                app.UseStaticFiles(new StaticFileOptions { FileProvider = new PhysicalFileProvider(devDir) });
            }
        }

        app.MapFallback(async ctx =>
        {
            if (ctx.Request.Path.StartsWithSegments("/api"))
            {
                ctx.Response.StatusCode = 404;
                return;
            }
            // 带扩展名的路径视为静态资源请求，找不到就返回 404，避免把 JS/CSS 当成 HTML 返回
            var lastSegment = ctx.Request.Path.Value?.Split('/').LastOrDefault() ?? "";
            if (lastSegment.Contains('.'))
            {
                ctx.Response.StatusCode = 404;
                return;
            }
            var index = FrontendEmbedded.ReadIndex(provider) ?? ReadDevIndex();
            if (index == null)
            {
                ctx.Response.ContentType = "text/html; charset=utf-8";
                await ctx.Response.WriteAsync("<h1>IIS Logs</h1><p>前端资源尚未构建，请先执行 scripts/build.ps1。</p>");
                return;
            }
            ctx.Response.ContentType = "text/html; charset=utf-8";
            ctx.Response.Headers.CacheControl = "no-cache";
            await ctx.Response.WriteAsync(index);
        });
    }

    private static string? ReadDevIndex()
    {
        try
        {
            var devDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "web", "dist"));
            var file = Path.Combine(devDir, "index.html");
            return File.Exists(file) ? File.ReadAllText(file) : null;
        }
        catch { return null; }
    }

    public static (IPAddress ip, int port) ParseListen(string listen)
    {
        var idx = listen.LastIndexOf(':');
        var ipStr = idx > 0 ? listen[..idx].Trim('[', ']') : "127.0.0.1";
        var port = idx > 0 && int.TryParse(listen[(idx + 1)..], out var p) ? p : 18080;
        return IPAddress.TryParse(ipStr, out var ip) ? (ip, port) : (IPAddress.Loopback, port);
    }
}

public static class FrontendEmbedded
{
    public static IFileProvider? TryCreate()
    {
        var provider = new Infrastructure.EmbeddedFrontendProvider(Assembly.GetExecutingAssembly());
        return provider.HasFiles ? provider : null;
    }

    public static string? ReadIndex(IFileProvider? provider)
    {
        if (provider == null) return null;
        var f = provider.GetFileInfo("index.html");
        if (!f.Exists || f.IsDirectory) return null;
        using var s = f.CreateReadStream();
        using var r = new StreamReader(s);
        return r.ReadToEnd();
    }
}
