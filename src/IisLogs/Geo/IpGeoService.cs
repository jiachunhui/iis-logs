using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using IP2Region.Net.Abstractions;
using IP2Region.Net.XDB;
using IisLogs.Config;

namespace IisLogs.Geo;

public sealed record IpGeoInfo(string Ip, string Location, string Country, string Region, string Province, string City, string Isp, bool IsPrivate)
{
    public static IpGeoInfo Unknown(string ip) => new(ip, "", "", "", "", "", "", false);
}

/// <summary>基于离线 ip2region 库的 IP 归属地查询（不联网，单机可用）。</summary>
public sealed class IpGeoService
{
    private const string EmbeddedResourceName = "iislogs.ip2region_v4.xdb";
    private readonly ConcurrentDictionary<string, IpGeoInfo> _cache = new(StringComparer.Ordinal);
    private readonly Func<AppConfig> _config;

    public bool Available { get; private set; }
    public string Status { get; private set; } = "not-loaded";
    public string XdbPath { get; private set; } = "";
    private ISearcher? _searcher;

    public IpGeoService(Func<AppConfig> config)
    {
        _config = config;
        Reload();
    }

    public void Reload()
    {
        var cfg = _config();
        XdbPath = ResolvePath(cfg);
        _searcher = null;
        Available = false;
        try
        {
            if (!cfg.Geo.Enable || string.IsNullOrWhiteSpace(XdbPath))
            {
                Status = "disabled";
                return;
            }
            if (!File.Exists(XdbPath) && string.IsNullOrWhiteSpace(cfg.Geo.XdbPath))
            {
                ExtractEmbedded(XdbPath);
            }
            if (!File.Exists(XdbPath))
            {
                Status = "xdb-not-found";
                return;
            }
            _searcher = new Searcher(CachePolicy.Content, XdbPath);
            Available = true;
            Status = "ok";
        }
        catch (Exception ex)
        {
            Status = "error: " + ex.Message;
        }
    }

    private static string ResolvePath(AppConfig cfg)
    {
        if (!string.IsNullOrWhiteSpace(cfg.Geo.XdbPath)) return Path.GetFullPath(cfg.Geo.XdbPath.Trim());
        if (!cfg.Geo.Enable) return "";
        return Path.Combine(AppPaths.DataDir, "ip2region_v4.xdb");
    }

    private static void ExtractEmbedded(string target)
    {
        try
        {
            var asm = Assembly.GetExecutingAssembly();
            using var s = asm.GetManifestResourceStream(EmbeddedResourceName);
            if (s == null) return;
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            var tmp = target + ".tmp";
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write))
            {
                s.CopyTo(fs);
            }
            File.Move(tmp, target, overwrite: true);
        }
        catch
        {
            // 解压失败时服务仍可运行，只是不显示归属地
        }
    }

    public IpGeoInfo Lookup(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return IpGeoInfo.Unknown("");
        return _cache.GetOrAdd(ip.Trim(), Compute);
    }

    public string GetLocation(string? ip) => Lookup(ip).Location;

    private IpGeoInfo Compute(string ip)
    {
        if (!IPAddress.TryParse(ip, out var addr))
            return IpGeoInfo.Unknown(ip);
        if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4();

        if (addr.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = addr.GetAddressBytes();
            if (b[0] == 10 || b[0] == 127 ||
                (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                (b[0] == 192 && b[1] == 168) ||
                (b[0] == 169 && b[1] == 254) ||
                (b[0] == 100 && b[1] >= 64 && b[1] <= 127))
                return new IpGeoInfo(ip, "内网/保留地址", "内网", "", "", "", "", true);
        }
        else
        {
            var b = addr.GetAddressBytes();
            if (addr.Equals(IPAddress.IPv6Loopback) || addr.Equals(IPAddress.IPv6Any) ||
                addr.IsIPv6LinkLocal || addr.IsIPv6SiteLocal || addr.IsIPv6Multicast ||
                (b[0] & 0xFE) == 0xFC)
                return new IpGeoInfo(ip, "内网/保留地址", "内网", "", "", "", "", true);
            // 离线库为 IPv4 版，IPv6 地址无法归属
            return new IpGeoInfo(ip, "", "", "", "", "", "", false);
        }

        if (_searcher == null) return IpGeoInfo.Unknown(ip);
        try
        {
            var raw = _searcher.Search(ip);
            if (string.IsNullOrWhiteSpace(raw)) return IpGeoInfo.Unknown(ip);
            // ip2region v4 数据格式：国家|省份|城市|ISP|国家代码，未知字段为 0
            var parts = raw.Split('|');
            string Clean(int i) => i < parts.Length && parts[i] != "0" ? parts[i].Trim() : "";
            var country = Clean(0);
            var province = Clean(1);
            var city = Clean(2);
            var isp = Clean(3);
            var countryCode = Clean(4);
            var region = province;

            if (isp == "内网IP" || country == "Reserved")
                return new IpGeoInfo(ip, "内网/保留地址", "内网", "", "", "", "", true);

            var locationParts = new List<string>();
            var countryLabel = countryCode.Length > 0 && countryCode != "CN" ? countryCode : country;
            if (country == "中国")
            {
                if (province.Length > 0) locationParts.Add(province);
                if (city.Length > 0 && city != province) locationParts.Add(city);
            }
            else
            {
                if (country.Length > 0) locationParts.Add(country);
                if (province.Length > 0) locationParts.Add(province);
                if (city.Length > 0 && city != province) locationParts.Add(city);
            }
            if (isp.Length > 0) locationParts.Add(isp);
            var location = string.Join(" ", locationParts);

            return new IpGeoInfo(ip, location, countryLabel, region, province, city, isp, false);
        }
        catch
        {
            return IpGeoInfo.Unknown(ip);
        }
    }
}
