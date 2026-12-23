using IisLogs.Config;
using IisLogs.Geo;
using IisLogs.Logs;
using IisLogs.Query;

namespace IisLogs.Tests;

public class GeoFilterIntegrationTests : IDisposable
{
    private readonly string _dir;
    private readonly AppConfig _cfg;
    private readonly CatalogService _catalog;
    private readonly IpGeoService _geo;
    private readonly QueryService _query;

    public GeoFilterIntegrationTests()
    {
        _dir = Path.Combine(Path.GetTempPath(), "iislogs-geo-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_dir);
        File.WriteAllText(Path.Combine(_dir, "u_ex261220.log"),
            "#Fields: date time cs-method cs-uri-stem c-ip cs(User-Agent) sc-status time-taken\n" +
            "2026-12-20 10:00:00 GET /a 114.114.114.114 Baiduspider/2.0 200 100\n" +
            "2026-12-20 10:01:00 GET /b 114.114.114.115 curl/8.5.0 200 50\n" +
            "2026-12-20 10:02:00 GET /c 8.8.8.8 Mozilla/5.0+Chrome/120 200 80\n" +
            "2026-12-20 10:03:00 GET /d 10.0.0.5 GPTBot/1.2 500 200\n");
        _cfg = new AppConfig
        {
            IisConfigPath = Path.Combine(_dir, "none.xml"),
            LogDirs = new List<string> { _dir },
            TimeZone = "UTC",
        };
        _cfg.Query.FileCacheSeconds = 0;
        _catalog = new CatalogService(() => _cfg);
        _geo = new IpGeoService(() => new AppConfig { Geo = new GeoConfig { Enable = false } });
        _query = new QueryService(_catalog, () => _cfg, _geo);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    [Fact]
    public async Task Rows_IncludeBotClassification()
    {
        var resp = await _query.ExecuteAsync(new QueryRequest { Limit = 10 }, CancellationToken.None);
        Assert.Equal(4, resp.Rows.Count);
        var baidu = resp.Rows.First(r => r.UriStem == "/a");
        Assert.Equal(BotDetector.Search, baidu.BotCategory);
        Assert.Equal("百度", baidu.BotName);
        Assert.True(baidu.IsBot);
        var chrome = resp.Rows.First(r => r.UriStem == "/c");
        Assert.False(chrome.IsBot);
        Assert.Equal(BotDetector.Browser, chrome.BotCategory);
        Assert.Equal("普通浏览器", chrome.BotLabel);
    }

    [Fact]
    public async Task FilterByBotCategoryAndIsBot()
    {
        var search = await _query.ExecuteAsync(new QueryRequest
        {
            Limit = 10,
            Filter = new FilterGroup { Conditions = { new FilterCondition { Field = "bot_category", Op = "eq", Value = "search" } } },
        }, CancellationToken.None);
        Assert.Single(search.Rows);
        Assert.Equal("/a", search.Rows[0].UriStem);

        var ai = await _query.ExecuteAsync(new QueryRequest
        {
            Limit = 10,
            Filter = new FilterGroup { Conditions = { new FilterCondition { Field = "bot_category", Op = "eq", Value = "ai" } } },
        }, CancellationToken.None);
        Assert.Single(ai.Rows);
        Assert.Equal("/d", ai.Rows[0].UriStem);

        var human = await _query.ExecuteAsync(new QueryRequest
        {
            Limit = 10,
            Filter = new FilterGroup { Conditions = { new FilterCondition { Field = "is_bot", Op = "eq", Value = "false" } } },
        }, CancellationToken.None);
        Assert.Single(human.Rows);
        Assert.Equal("/c", human.Rows[0].UriStem);
    }

    [Fact]
    public async Task SearchMatchesBotName()
    {
        var resp = await _query.ExecuteAsync(new QueryRequest { Limit = 10, Search = "Baidu" }, CancellationToken.None);
        Assert.Single(resp.Rows);
        Assert.Equal("/a", resp.Rows[0].UriStem);
    }

    [Fact]
    public async Task Aggregate_BotStatsAndTopIps()
    {
        var agg = await _query.AggregateAsync(new QueryRequest(), CancellationToken.None);
        Assert.Equal(4, agg.Total);
        Assert.Equal(3, agg.BotRequests); // baidu + curl + gptbot
        Assert.Equal(1, agg.BrowserRequests);
        Assert.Equal(3, agg.BotStats.Count);
        Assert.Contains(agg.BotStats, b => b.Name == "百度" && b.Count == 1 && b.UniqueIps == 1);
        Assert.Contains(agg.BotStats, b => b.Category == BotDetector.Ai);
        Assert.Equal(4, agg.TopIps.Count);
        var top = agg.TopIps[0];
        Assert.Equal("114.114.114.114", top.Ip);
        Assert.Equal("百度", top.BotName);
        Assert.False(string.IsNullOrEmpty(top.LastTime));
    }
}
