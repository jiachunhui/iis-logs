using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace IisLogs.Geo;

public sealed record BotInfo(string Category, string Name, string Label, bool IsBot);

/// <summary>根据 User-Agent 判定客户端类型：搜索引擎、AI 爬虫、SEO 采集、监控、脚本程序、普通浏览器。</summary>
public static class BotDetector
{
    private static readonly ConcurrentDictionary<string, BotInfo> Cache = new(StringComparer.Ordinal);

    public static BotInfo ClassifyCached(string? userAgent)
    {
        var ua = userAgent ?? "";
        if (Cache.TryGetValue(ua, out var cached)) return cached;
        var info = Classify(ua);
        if (Cache.Count < 20000) Cache.TryAdd(ua, info);
        return info;
    }
    public const string Search = "search";
    public const string Ai = "ai";
    public const string Seo = "seo";
    public const string Monitor = "monitor";
    public const string Script = "script";
    public const string Browser = "browser";
    public const string Other = "other";

    private static readonly (string[] Category, string Name, Regex Pattern)[] Rules =
    {
        // AI 爬虫 / 训练与检索抓取
        (new[] { Ai, Search }, "GPTBot", new Regex(@"GPTBot|OAI-SearchBot|ChatGPT-User", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        (new[] { Ai, Search }, "ClaudeBot", new Regex(@"ClaudeBot|anthropic-ai|Claude-Web", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        (new[] { Ai, Search }, "PerplexityBot", new Regex(@"PerplexityBot|Perplexity-User", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        (new[] { Ai, Seo }, "CCBot", new Regex(@"CCBot|Google-Extended|Applebot-Extended|meta-externalagent", RegexOptions.IgnoreCase | RegexOptions.Compiled)),

        // 搜索引擎
        (new[] { Search }, "百度", new Regex(@"Baiduspider|Baidu-YunGuanCe", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        (new[] { Search }, "Google", new Regex(@"Googlebot|Google-InspectionTool|AdsBot-Google|Mediapartners-Google", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        (new[] { Search }, "必应", new Regex(@"bingbot|msnbot|BingPreview|adidxbot", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        (new[] { Search }, "搜狗", new Regex(@"Sogou web spider|Sogou Pic Spider|Sogou News Spider|Sogou-Omni", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        (new[] { Search }, "360搜索", new Regex(@"360Spider|HaosouSpider", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        (new[] { Search }, "神马", new Regex(@"Yisouspider", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        (new[] { Search }, "字节跳动", new Regex(@"Bytespider|ByteDanceSpider|TikTokSpider|PetalBot|Amazonbot|Applebot(?!-Extended)", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        (new[] { Search }, "DuckDuckGo", new Regex(@"DuckDuckBot|DuckAssistBot", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        (new[] { Search }, "Yandex/其他搜索", new Regex(@"YandexBot|YandexImages|Yeti/|NaverBot|SeznamBot|Seznambot|SearchBot|Slurp|Exabot|ia_archiver|MJ12bot", RegexOptions.IgnoreCase | RegexOptions.Compiled)),

        // SEO / 数据采集工具
        (new[] { Seo }, "Ahrefs", new Regex(@"AhrefsBot|AhrefsSiteAudit", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        (new[] { Seo }, "Semrush", new Regex(@"SemrushBot|SemrushBot-SA|SiteAuditBot", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        (new[] { Seo }, "数据采集工具", new Regex(@"DataForSeoBot|DotBot|BLEXBot|BlexBot|Seodata|MegaIndex|SEOkicks|LinkpadBot|rogerbot|Screaming Frog|Botify|OnCrawl", RegexOptions.IgnoreCase | RegexOptions.Compiled)),

        // 可用性监控
        (new[] { Monitor }, "UptimeRobot", new Regex(@"UptimeRobot|Pingdom|StatusCake|Site24x7|Uptime-Kuma|UptimeKuma|Better Uptime|MonitorBot|Monitoring-Link|DatadogSynthetics", RegexOptions.IgnoreCase | RegexOptions.Compiled)),

        // 脚本 / 命令行 / 无头浏览器
        (new[] { Script }, "命令行/脚本", new Regex(@"^(curl/|Wget/|HTTPie/|python-requests|python-urllib|Python-|Go-http-client|Java/|okhttp|Apache-HttpClient|libwww-perl|LWP::|PHP/|node-fetch|axios|undici|PostmanRuntime|insomnia|Scrapy|aiohttp|httpx)", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
        (new[] { Script }, "无头浏览器", new Regex(@"HeadlessChrome|PhantomJS|SlimerJS|Selenium|Playwright|Puppeteer", RegexOptions.IgnoreCase | RegexOptions.Compiled)),

        // 普通浏览器
        (new[] { Browser }, "浏览器", new Regex(@"Mozilla/5\.0|Chrome/|Firefox/|Safari/|Edg/|Trident/|MSIE ", RegexOptions.IgnoreCase | RegexOptions.Compiled)),
    };

    public static BotInfo Classify(string? userAgent)
    {
        // IIS W3C 日志会把 UA 中的空格编码为 '+'，比较前先还原
        var ua = (userAgent ?? "").Trim().Replace('+', ' ');
        if (ua.Length == 0) return new BotInfo(Other, "未知", "未知", true);

        foreach (var (cats, name, rx) in Rules)
        {
            if (!rx.IsMatch(ua)) continue;
            var primary = cats[0];
            return new BotInfo(primary, name, CategoryLabel(primary), primary != Browser);
        }
        return new BotInfo(Other, "其他客户端", "其他", true);
    }

    public static string CategoryLabel(string category) => category switch
    {
        Search => "搜索引擎",
        Ai => "AI 爬虫",
        Seo => "SEO/采集",
        Monitor => "可用性监控",
        Script => "脚本/程序",
        Browser => "普通浏览器",
        _ => "其他",
    };
}
