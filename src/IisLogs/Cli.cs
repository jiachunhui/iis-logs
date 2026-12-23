using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using IisLogs.Auth;
using IisLogs.Config;
using IisLogs.HttpApi;
using IisLogs.Iis;
using IisLogs.Logs;
using IisLogs.Store;

namespace IisLogs;

public static class Cli
{
    private const string ServiceName = "IisLogs";

    public static int Run(string[] args)
    {
        var cmd = args[0].ToLowerInvariant();
        var opts = ParseOptions(args.Skip(1).ToArray());
        string? home = opts.GetValueOrDefault("home");
        string? config = opts.GetValueOrDefault("config");
        AppPaths.Init(home, config);

        return cmd switch
        {
            "init" => Init(opts),
            "passwd" or "password" => Passwd(opts),
            "doctor" => Doctor(),
            "install" => Install(),
            "uninstall" => Uninstall(),
            "start" => StartService(),
            "stop" => ServiceInstaller.Stop(ServiceName),
            "status" => Status(),
            "version" or "--version" => Version(),
            "help" or "--help" or "-h" => Help(),
            _ => Unknown(cmd),
        };
    }

    private static Dictionary<string, string?> ParseOptions(string[] args)
    {
        var d = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--")) continue;
            var key = args[i][2..];
            if (i + 1 < args.Length && !args[i + 1].StartsWith("--"))
            {
                d[key] = args[++i];
            }
            else d[key] = null;
        }
        return d;
    }

    private static int Init(Dictionary<string, string?> opts)
    {
        AppPaths.EnsureDirs();
        var cfg = ConfigLoader.Load();
        ConfigLoader.Normalize(cfg);
        ConfigLoader.Save(cfg);
        var store = new Store.Store(AppPaths.DbFile);
        var user = opts.GetValueOrDefault("user") ?? "admin";
        var pwd = opts.GetValueOrDefault("password");
        if (string.IsNullOrEmpty(pwd)) pwd = PromptPassword("请输入管理员密码（至少 8 位）: ");
        if (string.IsNullOrEmpty(pwd) || pwd.Length < 8)
        {
            Console.Error.WriteLine("密码长度至少 8 位。");
            return 1;
        }
        store.SetAdmin(user, PasswordHasher.Hash(pwd));
        store.AddAudit(user, "init-admin", "命令行初始化管理员账号", "local");
        Console.WriteLine($"已初始化管理员账号：{user}");
        Console.WriteLine($"配置文件：{AppPaths.ConfigFile}");
        Console.WriteLine($"监听地址：{cfg.Server.Listen}");
        if (ApiEndpoints.IsLoopbackListen(cfg.Server.Listen))
            Console.WriteLine("提示：当前仅监听本机。远程访问请在 config.yaml 中把 server.listen 改为 0.0.0.0:18080 并配置 TLS 证书。");
        return 0;
    }

    private static int Passwd(Dictionary<string, string?> opts)
    {
        var store = new Store.Store(AppPaths.DbFile);
        var admin = store.GetAdmin();
        if (admin == null)
        {
            Console.Error.WriteLine("尚未初始化管理员账号，请先运行 iis-logs init。");
            return 1;
        }
        var pwd = opts.GetValueOrDefault("password");
        if (string.IsNullOrEmpty(pwd)) pwd = PromptPassword("请输入新密码（至少 8 位）: ");
        if (string.IsNullOrEmpty(pwd) || pwd.Length < 8)
        {
            Console.Error.WriteLine("密码长度至少 8 位。");
            return 1;
        }
        store.SetAdmin(admin.Username, PasswordHasher.Hash(pwd));
        store.AddAudit(admin.Username, "passwd", "命令行修改密码", "local");
        Console.WriteLine($"已修改管理员 {admin.Username} 的密码。正在运行的服务需要重启后旧会话才全部失效。");
        return 0;
    }

    private static int Doctor()
    {
        var ok = true;
        var warnings = 0;
        void Check(string name, bool pass, string detail, bool fatal = true)
        {
            var status = pass ? "[ OK ]" : (fatal ? "[FAIL]" : "[WARN]");
            Console.WriteLine($"{status} {name}: {detail}");
            if (!pass)
            {
                if (fatal) ok = false;
                else warnings++;
            }
        }

        var cfg = ConfigLoader.Load();
        ConfigLoader.Normalize(cfg);
        Check("配置文件", File.Exists(AppPaths.ConfigFile), AppPaths.ConfigFile + (File.Exists(AppPaths.ConfigFile) ? "" : "（尚未生成，运行 init 自动创建）"));

        try
        {
            AppPaths.EnsureDirs();
            var probe = Path.Combine(AppPaths.DataDir, ".write-test");
            File.WriteAllText(probe, "ok");
            File.Delete(probe);
            Check("数据目录", true, AppPaths.DataDir);
        }
        catch (Exception ex)
        {
            Check("数据目录", false, AppPaths.DataDir + " 不可写: " + ex.Message);
        }

        try
        {
            var store = new Store.Store(AppPaths.DbFile);
            var admin = store.GetAdmin();
            Check("管理员账号", admin != null, admin != null ? admin.Username : "未初始化，请运行 iis-logs init");
        }
        catch (Exception ex)
        {
            Check("SQLite", false, ex.Message);
        }

        var discovery = new SiteDiscovery(cfg.IisConfigPath);
        var sites = discovery.Discover(cfg.LogDirs);
        if (string.IsNullOrWhiteSpace(cfg.IisConfigPath) && !File.Exists(discovery.IisConfigPath) && cfg.LogDirs.Count > 0)
            Check("IIS 配置", true, "未找到 applicationHost.config，已使用手工配置的日志目录 " + string.Join(", ", cfg.LogDirs), fatal: false);
        else
            Check("IIS 配置", discovery.Status == "ok", discovery.Status + " (" + discovery.IisConfigPath + ")");
        Check("发现的站点", sites.Count > 0, $"{sites.Count} 个站点/日志源");
        foreach (var s in sites)
        {
            var exists = Directory.Exists(s.LogDir);
            var readable = false;
            int files = 0;
            if (exists)
            {
                try
                {
                    files = Directory.EnumerateFiles(s.LogDir, "*.log").Count();
                    readable = true;
                }
                catch { }
            }
            Console.WriteLine($"       - {s.Name} (ID={s.Id}) {s.LogDir} 存在={exists} 可读={readable} 日志文件={files}");
            if (!exists)
            {
                warnings++;
                // IIS 站点未启用日志或从未产生日志时目录不存在，属正常情况，只提示不判失败
                Console.WriteLine("         （该站点目录不存在：可能未启用日志或尚无访问，可忽略）");
            }
        }

        try
        {
            var (ip, port) = Program.ParseListen(cfg.Server.Listen);
            var listener = new TcpListener(ip, port);
            listener.Start();
            listener.Stop();
            Check("监听端口", true, $"{ip}:{port} 可用");
        }
        catch (Exception ex)
        {
            Check("监听端口", false, $"{cfg.Server.Listen} 不可用: {ex.Message}");
        }

        if (!string.IsNullOrWhiteSpace(cfg.Server.TlsCert))
        {
            try
            {
                var cert = Config.TlsCertLoader.Load(cfg.Server.TlsCert, cfg.Server.TlsKey);
                Check("TLS 证书", cert.HasPrivateKey, Config.TlsCertLoader.Describe(cert) + (cert.HasPrivateKey ? "" : "（缺少私钥，请配置私钥 PEM 或使用 PFX）"));
            }
            catch (Exception ex)
            {
                Check("TLS 证书", false, ex.Message);
            }
        }
        else
        {
            var loopback = ApiEndpoints.IsLoopbackListen(cfg.Server.Listen);
            Check("TLS 配置", loopback, loopback ? "仅本机监听，可暂不配置 TLS" : "远程监听必须配置 TLS");
        }

        var key = ConfigLoader.ResolveApiKey(cfg);
        Check("AI 配置", !string.IsNullOrWhiteSpace(key), string.IsNullOrWhiteSpace(key)
            ? $"未配置 API Key（可选功能；可在设置页或环境变量 {cfg.Ai.ApiKeyEnv} 中配置）"
            : $"BaseUrl={cfg.Ai.BaseUrl} Model={cfg.Ai.Model}", fatal: false);

        Console.WriteLine(ok
            ? (warnings > 0 ? $"\n自检通过（{warnings} 项警告，不影响使用）。" : "\n自检通过。")
            : "\n自检存在失败项，请根据提示处理。");
        return ok ? 0 : 1;
    }

    private static int Status()
    {
        var cfg = ConfigLoader.Load();
        ConfigLoader.Normalize(cfg);
        var (ip, port) = Program.ParseListen(cfg.Server.Listen);
        var scheme = string.IsNullOrWhiteSpace(cfg.Server.TlsCert) ? "http" : "https";
        Console.WriteLine($"配置文件：{AppPaths.ConfigFile}");
        Console.WriteLine($"监听地址：{cfg.Server.Listen}（{scheme}）");
        Console.WriteLine($"TLS 证书：{(string.IsNullOrWhiteSpace(cfg.Server.TlsCert) ? "未配置" : (cfg.Server.TlsCert.Trim().Contains("-----BEGIN") ? "内联 PEM 文本" : cfg.Server.TlsCert))}");

        if (OperatingSystem.IsWindows())
        {
            if (ServiceInstaller.TryGetState(ServiceName, out var state, out var exitCode))
                Console.WriteLine($"Windows 服务：{ServiceInstaller.StateNameOf(state)}" + (exitCode != 0 ? $"（退出码 {exitCode}）" : ""));
            else
                Console.WriteLine("Windows 服务：未安装");
        }

        var probeHost = IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)
            ? "127.0.0.1" : ip.ToString();
        bool listening = false;
        string connectError = "";
        try
        {
            using var tcp = new TcpClient();
            var task = tcp.ConnectAsync(probeHost, port);
            if (task.Wait(1500) && tcp.Connected) listening = true;
            else connectError = "连接超时";
        }
        catch (Exception ex) { connectError = ex.InnerException?.Message ?? ex.Message; }

        Console.WriteLine(listening
            ? $"端口检测：{probeHost}:{port} 可以连接"
            : $"端口检测：{probeHost}:{port} 无法连接（{connectError}）");

        var log = Path.Combine(AppPaths.DataDir, "startup.log");
        if (File.Exists(log))
        {
            var lines = File.ReadAllLines(log);
            Console.WriteLine("最近启动记录：");
            foreach (var l in lines.TakeLast(5)) Console.WriteLine("  " + l);
        }

        if (listening)
        {
            Console.WriteLine();
            Console.WriteLine($"本机访问：{scheme}://127.0.0.1:{port}/");
            if (!ApiEndpoints.IsLoopbackListen(cfg.Server.Listen))
                Console.WriteLine($"远程访问：{scheme}://<服务器IP或域名>:{port}/（需防火墙放行 TCP {port}）");
        }
        return 0;
    }

    private static int StartService()
    {
        // 启动前先做配置自检，避免服务启动失败时只看到 SCM 的笼统报错
        var cfg = ConfigLoader.Load();
        if (ConfigLoader.LastError != null)
        {
            Console.Error.WriteLine("配置文件解析失败：" + ConfigLoader.LastError);
            Console.Error.WriteLine($"请检查 {AppPaths.ConfigFile}");
            return 1;
        }
        if (!string.IsNullOrWhiteSpace(cfg.Server.TlsCert))
        {
            try
            {
                var cert = Config.TlsCertLoader.Load(cfg.Server.TlsCert, cfg.Server.TlsKey);
                if (!cert.HasPrivateKey)
                {
                    Console.Error.WriteLine("启动服务失败：TLS 证书不包含私钥。请配置包含私钥的 PFX，或同时粘贴/配置证书 PEM 与私钥 PEM。");
                    return 1;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("启动服务失败：TLS 证书配置无效：" + ex.Message);
                Console.Error.WriteLine($"请检查 {AppPaths.ConfigFile} 中的 server.tlsCert / server.tlsKey");
                return 1;
            }
        }
        var code = ServiceInstaller.Start(ServiceName);
        if (code != 0)
            Console.Error.WriteLine("提示：可运行 `iis-logs doctor` 查看配置与证书问题，或查看 Windows 事件查看器 → Windows 日志 → 应用程序 中来源为 IisLogs 的记录。");
        return code;
    }

    private static int Install()
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("仅支持 Windows 服务。");
            return 1;
        }
        var exe = Environment.ProcessPath ?? "";
        if (string.IsNullOrEmpty(exe)) { Console.Error.WriteLine("无法定位当前 exe 路径"); return 1; }
        return ServiceInstaller.Install(ServiceName, "IIS Logs", "IIS Logs - IIS 日志查看与分析服务", exe, AppPaths.ConfigFile);
    }

    private static int Uninstall()
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("仅支持 Windows 服务。");
            return 1;
        }
        return ServiceInstaller.Uninstall(ServiceName);
    }

    private static int Version()
    {
        Console.WriteLine("iis-logs " + (Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.0.0"));
        return 0;
    }

    private static int Help()
    {
        Console.WriteLine("""
            iis-logs - IIS 日志查看与分析工具

            用法:
              iis-logs run [--home <目录>] [--config <文件>]   启动 Web 服务
              iis-logs init [--user admin] [--password xxx]    初始化配置和管理员账号
              iis-logs passwd [--password xxx]                 修改管理员密码
              iis-logs doctor                                  环境自检
              iis-logs install                                 安装为 Windows 服务
              iis-logs uninstall                               卸载 Windows 服务
              iis-logs start / stop                            启动/停止 Windows 服务
              iis-logs status                                  查看服务状态与端口监听
              iis-logs version                                 显示版本
            """);
        return 0;
    }

    private static int Unknown(string cmd)
    {
        Console.Error.WriteLine($"未知命令：{cmd}");
        Help();
        return 1;
    }

    private static string PromptPassword(string prompt)
    {
        Console.Write(prompt);
        if (Console.IsInputRedirected)
        {
            var line = Console.ReadLine();
            Console.WriteLine();
            return line ?? "";
        }
        var sb = new System.Text.StringBuilder();
        while (true)
        {
            var k = Console.ReadKey(intercept: true);
            if (k.Key == ConsoleKey.Enter) { Console.WriteLine(); break; }
            if (k.Key == ConsoleKey.Backspace) { if (sb.Length > 0) { sb.Length--; Console.Write("\b \b"); } continue; }
            if (char.IsControl(k.KeyChar)) continue;
            sb.Append(k.KeyChar);
            Console.Write('*');
        }
        return sb.ToString();
    }
}
