using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace IisLogs.Config;

public class AppConfig
{
    public ServerConfig Server { get; set; } = new();
    public List<string> LogDirs { get; set; } = new();
    public string IisConfigPath { get; set; } = "";
    public string TimeZone { get; set; } = "Local";
    public ExportConfig Export { get; set; } = new();
    public AiConfig Ai { get; set; } = new();
    public QueryConfig Query { get; set; } = new();
    public GeoConfig Geo { get; set; } = new();
    public ThreatConfig Threat { get; set; } = new();
}

public class ThreatConfig
{
    /// <summary>是否启用非法/攻击请求识别（关闭后所有请求都不判为威胁）。</summary>
    public bool Enable { get; set; } = true;

    /// <summary>「漏洞扫描探测」是否计入非法请求总数与高亮（误报主要来自这一类，可单独关掉，仍可在明细里按 threat_category=scanner 单查）。</summary>
    public bool CountScanner { get; set; } = true;

    /// <summary>命中这些路径子串（不区分大小写）的请求一律不判为非法——用于豁免站点自身的正常应用路径（如 /ueditor/net/upload）。</summary>
    public List<string> IgnorePaths { get; set; } = new();

    /// <summary>这些来源 IP 不判为非法；支持精确匹配与以 * 结尾的前缀（如 10.0.0.*、203.0.113.）。</summary>
    public List<string> IgnoreIps { get; set; } = new();

    /// <summary>这些站点名（精确匹配）完全不判为非法。</summary>
    public List<string> IgnoreSites { get; set; } = new();
}

public class GeoConfig
{
    /// <summary>是否启用 IP 归属地查询（使用内置离线 ip2region 库）。</summary>
    public bool Enable { get; set; } = true;

    /// <summary>自定义 ip2region v4 xdb 文件路径；留空使用内置库解压到数据目录。</summary>
    public string XdbPath { get; set; } = "";
}

public class ServerConfig
{
    public string Listen { get; set; } = "127.0.0.1:18080";
    public string TlsCert { get; set; } = "";
    public string TlsKey { get; set; } = "";
    public int SessionIdleMinutes { get; set; } = 480;
}

public class ExportConfig
{
    public int MaxRows { get; set; } = 500000;
}

public class AiConfig
{
    public string BaseUrl { get; set; } = "https://api.deepseek.com/v1";
    public string ApiKey { get; set; } = "";
    public string ApiKeyEnv { get; set; } = "IISLOGS_AI_KEY";
    public string Model { get; set; } = "deepseek-chat";
    public int TimeoutSeconds { get; set; } = 120;
    public int MaxTokens { get; set; } = 2048;
    public int SampleRows { get; set; } = 80;
}

public class QueryConfig
{
    public int ScanConcurrency { get; set; } = 4;
    public int TimeoutSeconds { get; set; } = 120;
    public int MaxLineLength { get; set; } = 65536;
    public int FileCacheSeconds { get; set; } = 30;
    public int MaxScanFiles { get; set; } = 400;
}

public static class AppPaths
{
    public static string Home { get; private set; } = "";
    public static string? ConfigOverride { get; private set; }

    public static void Init(string? overrideHome = null, string? configFile = null)
    {
        ConfigOverride = string.IsNullOrWhiteSpace(configFile) ? null : Path.GetFullPath(configFile);
        string h;
        if (!string.IsNullOrWhiteSpace(overrideHome)) h = overrideHome;
        else if (ConfigOverride != null) h = Path.GetDirectoryName(ConfigOverride) ?? ".";
        else h = Environment.GetEnvironmentVariable("IISLOGS_HOME")
                  ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "IISLogs");
        Home = Path.GetFullPath(h);
    }

    public static string ConfigFile => ConfigOverride ?? Path.Combine(Home, "config.yaml");
    public static string DataDir => Path.Combine(Home, "data");
    public static string DbFile => Path.Combine(DataDir, "iislogs.db");
    public static string TempDir => Path.Combine(DataDir, "tmp");

    public static void EnsureDirs()
    {
        Directory.CreateDirectory(Home);
        Directory.CreateDirectory(DataDir);
        Directory.CreateDirectory(TempDir);
    }
}

public static class ConfigLoader
{
    private static readonly ISerializer Serializer = new SerializerBuilder()
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .Build();

    private static readonly IDeserializer Deserializer = new DeserializerBuilder()
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .IgnoreUnmatchedProperties()
        .Build();

    public static string? LastError { get; private set; }

    public static AppConfig Load()
    {
        LastError = null;
        if (!File.Exists(AppPaths.ConfigFile)) return new AppConfig();
        try
        {
            var yaml = File.ReadAllText(AppPaths.ConfigFile);
            var cfg = Deserializer.Deserialize<AppConfig>(yaml) ?? new AppConfig();
            Normalize(cfg);
            return cfg;
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            return new AppConfig();
        }
    }

    public static void Save(AppConfig cfg)
    {
        AppPaths.EnsureDirs();
        var yaml = Serializer.Serialize(cfg);
        File.WriteAllText(AppPaths.ConfigFile, yaml);
    }

    public static void Normalize(AppConfig cfg)
    {
        cfg.Server ??= new ServerConfig();
        cfg.Server.TlsCert = (cfg.Server.TlsCert ?? "").Trim();
        cfg.Server.TlsKey = (cfg.Server.TlsKey ?? "").Trim();
        if (string.IsNullOrWhiteSpace(cfg.Server.Listen)) cfg.Server.Listen = "127.0.0.1:18080";
        if (cfg.Server.SessionIdleMinutes <= 0) cfg.Server.SessionIdleMinutes = 480;
        if (cfg.Query.ScanConcurrency <= 0) cfg.Query.ScanConcurrency = Math.Min(8, Environment.ProcessorCount);
        if (cfg.Query.TimeoutSeconds <= 0) cfg.Query.TimeoutSeconds = 120;
        if (cfg.Query.MaxLineLength < 4096) cfg.Query.MaxLineLength = 65536;
        if (cfg.Query.FileCacheSeconds < 0) cfg.Query.FileCacheSeconds = 30;
        if (cfg.Query.MaxScanFiles <= 0) cfg.Query.MaxScanFiles = 400;
        if (cfg.Export.MaxRows <= 0) cfg.Export.MaxRows = 500000;
        if (cfg.Ai.TimeoutSeconds <= 0) cfg.Ai.TimeoutSeconds = 120;
        if (cfg.Ai.MaxTokens <= 0) cfg.Ai.MaxTokens = 2048;
        if (cfg.Ai.SampleRows <= 0) cfg.Ai.SampleRows = 80;
        if (string.IsNullOrWhiteSpace(cfg.Ai.BaseUrl)) cfg.Ai.BaseUrl = "https://api.deepseek.com/v1";
        if (string.IsNullOrWhiteSpace(cfg.Ai.ApiKeyEnv)) cfg.Ai.ApiKeyEnv = "IISLOGS_AI_KEY";
        cfg.Geo ??= new GeoConfig();
        if (cfg.Geo.XdbPath == null) cfg.Geo.XdbPath = "";
        cfg.LogDirs ??= new();
        cfg.Threat ??= new ThreatConfig();
        cfg.Threat.IgnorePaths ??= new();
        cfg.Threat.IgnoreIps ??= new();
        cfg.Threat.IgnoreSites ??= new();
    }

    public static string ResolveApiKey(AppConfig cfg)
    {
        if (!string.IsNullOrWhiteSpace(cfg.Ai.ApiKey)) return cfg.Ai.ApiKey.Trim();
        var env = Environment.GetEnvironmentVariable(cfg.Ai.ApiKeyEnv);
        return env?.Trim() ?? "";
    }
}
