using System.Xml.Linq;

namespace IisLogs.Iis;

public record SiteInfo(string Id, string Name, string[] Bindings, string LogDir, string LogFormat);

public class SiteDiscovery
{
    public string IisConfigPath { get; }
    public string DefaultLogRoot { get; }

    public SiteDiscovery(string? configPath = null)
    {
        IisConfigPath = string.IsNullOrWhiteSpace(configPath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "inetsrv", "config", "applicationHost.config")
            : configPath;
        DefaultLogRoot = Path.Combine(Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? "C:\\", "inetpub", "logs", "LogFiles");
    }

    public string Status { get; private set; } = "not-read";

    /// <summary>解析 applicationHost.config，返回站点列表；失败时返回空列表并记录原因。</summary>
    public List<SiteInfo> Discover(List<string> extraLogDirs)
    {
        var sites = new List<SiteInfo>();
        string globalLogDir = DefaultLogRoot;
        string globalFormat = "W3C";

        try
        {
            if (File.Exists(IisConfigPath))
            {
                // 共享读，不阻塞 IIS 配置写入
                using var fs = new FileStream(IisConfigPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var doc = XDocument.Load(fs);
                var sitesEl = doc.Root?.Element("system.applicationHost")?.Element("sites");
                var globalLogEl = sitesEl?.Element("logFile");
                if (globalLogEl != null)
                {
                    var d = (string?)globalLogEl.Attribute("directory");
                    if (!string.IsNullOrWhiteSpace(d)) globalLogDir = Expand(d);
                    var f = (string?)globalLogEl.Attribute("logFormat");
                    if (!string.IsNullOrWhiteSpace(f)) globalFormat = f;
                }

                if (sitesEl != null)
                {
                    foreach (var s in sitesEl.Elements("site"))
                    {
                        var id = (string?)s.Attribute("id") ?? "";
                        var name = (string?)s.Attribute("name") ?? id;
                        if (string.IsNullOrEmpty(id)) continue;

                        var bindings = s.Element("bindings")?.Elements("binding")
                            .Select(b => (string?)b.Attribute("bindingInformation") ?? "")
                            .Where(b => b.Length > 0).ToArray() ?? Array.Empty<string>();

                        var logEl = s.Element("logFile");
                        var dir = (string?)logEl?.Attribute("directory");
                        var fmt = (string?)logEl?.Attribute("logFormat");
                        var siteDir = !string.IsNullOrWhiteSpace(dir)
                            ? Path.Combine(Expand(dir), "W3SVC" + id)
                            : Path.Combine(globalLogDir, "W3SVC" + id);
                        if (!string.IsNullOrWhiteSpace(dir) && Path.GetFileName(Expand(dir)).StartsWith("W3SVC", StringComparison.OrdinalIgnoreCase))
                            siteDir = Expand(dir);

                        sites.Add(new SiteInfo(id, name, bindings, siteDir, string.IsNullOrWhiteSpace(fmt) ? globalFormat : fmt));
                    }
                }
                Status = "ok";
            }
            else
            {
                Status = "config-not-found";
            }
        }
        catch (Exception ex)
        {
            Status = "error: " + ex.Message;
        }

        // 手工目录：无法从配置匹配的目录，作为一个独立日志源
        foreach (var raw in extraLogDirs)
        {
            var dir = Expand(raw);
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) continue;
            if (sites.Any(s => SamePath(s.LogDir, dir))) continue;

            // 如果是 .../LogFiles 根目录，展开其下 W3SVC*
            var nameLower = Path.GetFileName(dir).ToLowerInvariant();
            if (nameLower == "logfiles")
            {
                try
                {
                    foreach (var sub in Directory.GetDirectories(dir, "W3SVC*"))
                    {
                        var subName = Path.GetFileName(sub);
                        if (sites.Any(s => SamePath(s.LogDir, sub))) continue;
                        var id = subName.Substring(5);
                        sites.Add(new SiteInfo(id, "手工-" + subName, Array.Empty<string>(), sub, "W3C"));
                    }
                }
                catch { }
                continue;
            }

            var dirName = Path.GetFileName(dir);
            var sid = dirName.StartsWith("W3SVC", StringComparison.OrdinalIgnoreCase) ? dirName.Substring(5) : dirName;
            sites.Add(new SiteInfo(sid, "手工-" + dirName, Array.Empty<string>(), dir, "W3C"));
        }

        return sites;
    }

    public static string Expand(string path) =>
        Environment.ExpandEnvironmentVariables(path.Replace('/', '\\')).Trim();

    public static bool SamePath(string a, string b)
    {
        try
        {
            return string.Equals(Path.GetFullPath(a).TrimEnd('\\'), Path.GetFullPath(b).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }
}
