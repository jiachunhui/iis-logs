using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace IisLogs.Geo;

public sealed record BotVerifyResult(string Ip, string Hostname, bool HasPtr, bool Verified, bool Spoofed, string Reason);

/// <summary>
/// 反向 DNS（PTR）校验：搜索引擎/AI 爬虫的 UA 极易伪造，真爬虫的 IP 反查域名应落在官方网段。
/// 只做按需查询（IP/爬虫分析面板展示时），不进日志扫描热路径；结果按 IP 缓存一段时间。
/// </summary>
public static class BotVerifier
{
    // 各引擎官方反向域名后缀（小写，命中其一即视为该引擎真实爬虫）
    private static readonly Dictionary<string, string[]> EngineDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Google"] = new[] { ".googlebot.com", ".google.com", ".googleusercontent.com" },
        ["必应"] = new[] { ".bing.com", ".msn.com", ".search.msn.com" },
        ["百度"] = new[] { ".baidu.com" },
        ["搜狗"] = new[] { ".sogou.com" },
        ["360搜索"] = new[] { ".360.cn", ".qihoo.com" },
        ["神马"] = new[] { ".sm.cn", ".alibaba.com" },
        ["字节跳动"] = new[] { ".bytedance.com", ".tiktok.com" },
        ["DuckDuckGo"] = new[] { ".duckduckgo.com" },
        ["Yandex/其他搜索"] = new[] { ".yandex.ru", ".yandex.com" },
        ["GPTBot"] = new[] { "crawl-66-249-", ".openai.com", "copilot.com" },
        ["ClaudeBot"] = new[] { ".anthropic.com" },
        ["PerplexityBot"] = new[] { ".perplexity.ai" },
    };

    private static readonly string[] AnyCrawlerSuffixes = EngineDomains.Values.SelectMany(v => v).ToArray();

    private static readonly ConcurrentDictionary<string, (BotVerifyResult R, DateTime At)> Cache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly TimeSpan Ttl = TimeSpan.FromHours(6);

    public static void Clear() => Cache.Clear();

    private static bool IsPublic(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return false;
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal) return false;
            var b = ip.GetAddressBytes();
            if ((b[0] & 0xfe) == 0xfc) return false; // fc00::/7 ULA
            return true;
        }
        var b4 = ip.GetAddressBytes();
        // 10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, 100.64/10, 0/8, 127
        return !(b4[0] == 10 || (b4[0] == 172 && b4[1] >= 16 && b4[1] <= 31) || (b4[0] == 192 && b4[1] == 168)
                 || b4[0] == 127 || (b4[0] == 169 && b4[1] == 254) || (b4[0] == 100 && b4[1] >= 64 && b4[1] <= 127) || b4[0] == 0);
    }

    public static async Task<BotVerifyResult> VerifyAsync(string ip, string claimedName, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(ip)) return new BotVerifyResult(ip, "", false, false, false, "无 IP");
        if (Cache.TryGetValue(ip, out var hit) && DateTime.UtcNow - hit.At < Ttl) return hit.R;
        if (!IPAddress.TryParse(ip, out var addr) || !IsPublic(addr))
        {
            var r = new BotVerifyResult(ip, "", false, false, false, "内网/无效地址，跳过");
            return r;
        }

        string host = "";
        bool hasPtr = false;
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(3));
            var entry = await Dns.GetHostEntryAsync(addr.ToString(), cts.Token);
            host = (entry.HostName ?? "").Trim().ToLowerInvariant();
            hasPtr = !string.IsNullOrEmpty(host) && !string.Equals(host, ip, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            // 无 PTR / 超时
        }

        BotVerifyResult result;
        if (!hasPtr)
        {
            result = new BotVerifyResult(ip, "", false, false, false, "无 PTR 记录（真搜索引擎一般有，可能为伪造 UA 或普通访客）");
        }
        else
        {
            // 优先按声明引擎核对
            string? matchedEngine = null; bool engineMatch = false;
            if (!string.IsNullOrEmpty(claimedName) && EngineDomains.TryGetValue(claimedName, out var suffixes))
            {
                engineMatch = suffixes.Any(s => host.EndsWith(s, StringComparison.OrdinalIgnoreCase) || host.Contains(s, StringComparison.OrdinalIgnoreCase));
                if (engineMatch) matchedEngine = claimedName;
            }
            bool anyCrawler = AnyCrawlerSuffixes.Any(s => host.EndsWith(s, StringComparison.OrdinalIgnoreCase) || host.Contains(s, StringComparison.OrdinalIgnoreCase));
            if (engineMatch)
                result = new BotVerifyResult(ip, host, true, true, false, $"{claimedName} 官方网段，已验证");
            else if (anyCrawler)
            {
                var eng = EngineDomains.FirstOrDefault(kv => kv.Value.Any(s => host.EndsWith(s, StringComparison.OrdinalIgnoreCase) || host.Contains(s, StringComparison.OrdinalIgnoreCase))).Key;
                result = new BotVerifyResult(ip, host, true, true, false, $"真实爬虫（{eng ?? "已知引擎"}），与声明 UA 名称不完全一致");
            }
            else
                result = new BotVerifyResult(ip, host, true, false, true, $"PTR={host}，不属于任何已知搜索引擎网段，疑似伪造爬虫 UA");
        }

        if (Cache.Count > 50000) Cache.Clear();
        Cache[ip] = (result, DateTime.UtcNow);
        return result;
    }
}
