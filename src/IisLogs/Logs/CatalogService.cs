using System.Collections.Concurrent;
using IisLogs.Config;
using IisLogs.Iis;

namespace IisLogs.Logs;

public sealed class SiteSummary
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string[] Bindings { get; set; } = Array.Empty<string>();
    public string LogDir { get; set; } = "";
    public bool Exists { get; set; }
    public int FileCount { get; set; }
    public long TotalBytes { get; set; }
    public string? MinDate { get; set; }
    public string? MaxDate { get; set; }
    public string LogFormat { get; set; } = "W3C";
}

public sealed class CatalogSnapshot
{
    public DateTime RefreshedUtc { get; init; }
    public List<SiteSummary> Sites { get; init; } = new();
    public List<LogFileInfo> Files { get; init; } = new();
    public string DiscoveryStatus { get; init; } = "";
}

public class CatalogService
{
    private readonly Func<AppConfig> _config;
    private readonly object _lock = new();
    private readonly ConcurrentDictionary<string, (DateTime created, LogFileMeta meta)> _headerCache = new();
    private CatalogSnapshot _snapshot = new() { RefreshedUtc = DateTime.MinValue, DiscoveryStatus = "not-loaded" };
    private DateTime _lastRefresh = DateTime.MinValue;

    public CatalogService(Func<AppConfig> config)
    {
        _config = config;
    }

    public CatalogSnapshot Current
    {
        get { lock (_lock) return _snapshot; }
    }

    public CatalogSnapshot GetSnapshot(bool force = false)
    {
        var cfg = _config();
        lock (_lock)
        {
            if (!force && (DateTime.UtcNow - _lastRefresh).TotalSeconds < Math.Max(1, cfg.Query.FileCacheSeconds))
                return _snapshot;
        }
        return Refresh(force);
    }

    public CatalogSnapshot Refresh(bool force = true)
    {
        lock (_lock)
        {
            if (!force && (DateTime.UtcNow - _lastRefresh).TotalSeconds < 5)
                return _snapshot;
            var cfg = _config();
            var discovery = new SiteDiscovery(cfg.IisConfigPath);
            var rawSites = discovery.Discover(cfg.LogDirs ?? new List<string>());

            var sites = new List<SiteSummary>();
            var files = new List<LogFileInfo>();
            var seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var s in rawSites)
            {
                string fullDir;
                try { fullDir = Path.GetFullPath(s.LogDir); } catch { continue; }
                if (!seenDirs.Add(fullDir)) continue;

                var summary = new SiteSummary
                {
                    Id = s.Id, Name = s.Name, Bindings = s.Bindings, LogDir = fullDir,
                    LogFormat = s.LogFormat, Exists = Directory.Exists(fullDir)
                };
                var siteFiles = new List<LogFileInfo>();
                if (summary.Exists)
                {
                    try
                    {
                        foreach (var path in Directory.EnumerateFiles(fullDir, "*.log"))
                        {
                            if (!seenFiles.Add(path)) continue;
                            FileInfo fi;
                            try { fi = new FileInfo(path); } catch { continue; }
                            if (!fi.Exists) continue;
                            var meta = GetMeta(fi);
                            if (meta.Fields.Length == 0) continue; // 非 W3C 日志（如 NCSA）暂不解析
                            var date = W3cParser.DateFromFileName(fi.Name)
                                       ?? (DateOnly.TryParse(meta.FileDate, out var d) ? d : DateOnly.FromDateTime(fi.LastWriteTimeUtc));
                            siteFiles.Add(new LogFileInfo
                            {
                                SiteId = s.Id, SiteName = s.Name, Path = path, Name = fi.Name,
                                Size = fi.Length, LastWriteUtc = fi.LastWriteTimeUtc, Date = date,
                                Fields = meta.Fields, HeaderEndOffset = meta.HeaderEndOffset,
                                HeaderLineCount = meta.HeaderLineCount
                            });
                        }
                    }
                    catch { }
                }

                siteFiles.Sort((a, b) => a.Date != b.Date ? a.Date.CompareTo(b.Date) : string.CompareOrdinal(a.Name, b.Name));
                if (siteFiles.Count > 0)
                {
                    siteFiles[^1].IsCurrent = true;
                    summary.FileCount = siteFiles.Count;
                    summary.TotalBytes = siteFiles.Sum(f => f.Size);
                    summary.MinDate = siteFiles[0].Date.ToString("yyyy-MM-dd");
                    summary.MaxDate = siteFiles[^1].Date.ToString("yyyy-MM-dd");
                }
                sites.Add(summary);
                files.AddRange(siteFiles);
            }

            _snapshot = new CatalogSnapshot
            {
                RefreshedUtc = DateTime.UtcNow,
                Sites = sites,
                Files = files,
                DiscoveryStatus = discovery.Status
            };
            _lastRefresh = DateTime.UtcNow;
            return _snapshot;
        }
    }

    private LogFileMeta GetMeta(FileInfo fi)
    {
        var key = fi.FullName;
        if (_headerCache.TryGetValue(key, out var cached) && cached.created == fi.CreationTimeUtc)
            return cached.meta;
        var meta = W3cParser.ParseHeader(fi.FullName);
        _headerCache[key] = (fi.CreationTimeUtc, meta);
        return meta;
    }
}
