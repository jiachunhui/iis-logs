using System.Text;
using IisLogs.Config;
using IisLogs.Logs;
using IisLogs.Query;

namespace IisLogs.Tests;

public class QueryIntegrationTests : IDisposable
{
    private readonly string _dir;
    private readonly AppConfig _cfg;
    private readonly CatalogService _catalog;
    private readonly QueryService _query;

    private const string Fields = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken cs-host\n";

    public QueryIntegrationTests()
    {
        _dir = Path.Combine(Path.GetTempPath(), "iislogs-it-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_dir);
        WriteLog("u_ex261219.log", new[]
        {
            "2026-12-19 10:00:00 10.0.0.1 GET /a - 80 - 1.1.1.1 UA1 - 200 0 0 10 example.com",
            "2026-12-19 10:01:00 10.0.0.1 GET /b - 80 - 1.1.1.2 UA2 - 404 0 0 20 example.com",
            "2026-12-19 10:02:00 10.0.0.1 POST /c - 80 - 1.1.1.3 UA1 - 500 0 0 3000 example.com",
        });
        WriteLog("u_ex261220.log", new[]
        {
            "2026-12-20 10:00:00 10.0.0.1 GET /d - 80 - 1.1.1.1 UA1 - 200 0 0 15 example.com",
            "2026-12-20 10:01:00 10.0.0.1 GET /e - 80 - 1.1.1.2 UA2 - 503 0 0 2500 example.com",
            "2026-12-20 10:02:00 10.0.0.1 GET /f - 80 - 1.1.1.3 UA3 - 500 0 0 1800 example.com",
            "2026-12-20 10:03:00 10.0.0.1 GET /g - 80 - 1.1.1.1 UA1 - 302 0 0 5 example.com",
        });
        _cfg = new AppConfig
        {
            IisConfigPath = Path.Combine(_dir, "no-such-config.xml"),
            LogDirs = new List<string> { _dir },
            TimeZone = "UTC",
        };
        _cfg.Query.FileCacheSeconds = 0;
        _cfg.Query.ScanConcurrency = 2;
        _catalog = new CatalogService(() => _cfg);
        _query = new QueryService(_catalog, () => _cfg);
    }

    private void WriteLog(string name, string[] lines)
    {
        File.WriteAllText(Path.Combine(_dir, name), "#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n" + Fields + string.Join("\n", lines) + "\n", Encoding.UTF8);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    [Fact]
    public async Task Query_Descending_ReturnsNewestFirst()
    {
        var resp = await _query.ExecuteAsync(new QueryRequest { Limit = 3 }, CancellationToken.None);
        Assert.Equal(3, resp.Rows.Count);
        Assert.Equal("/g", resp.Rows[0].UriStem);
        Assert.Equal("/f", resp.Rows[1].UriStem);
        Assert.Equal("/e", resp.Rows[2].UriStem);
        Assert.True(resp.HasMore);
        Assert.NotNull(resp.NextCursor);
    }

    [Fact]
    public async Task Query_CursorPagination_HasNoDuplicatesAndCoversAll()
    {
        var seen = new List<string>();
        string? cursor = null;
        for (int page = 0; page < 10; page++)
        {
            var resp = await _query.ExecuteAsync(new QueryRequest { Limit = 2, Cursor = cursor }, CancellationToken.None);
            seen.AddRange(resp.Rows.Select(r => r.UriStem));
            cursor = resp.NextCursor;
            if (cursor == null) break;
        }
        Assert.Equal(new[] { "/g", "/f", "/e", "/d", "/c", "/b", "/a" }, seen);
    }

    [Fact]
    public async Task Query_Ascending_CursorPagination()
    {
        var seen = new List<string>();
        string? cursor = null;
        for (int page = 0; page < 10; page++)
        {
            var resp = await _query.ExecuteAsync(new QueryRequest { Limit = 3, Sort = "asc", Cursor = cursor }, CancellationToken.None);
            seen.AddRange(resp.Rows.Select(r => r.UriStem));
            cursor = resp.NextCursor;
            if (cursor == null) break;
        }
        Assert.Equal(new[] { "/a", "/b", "/c", "/d", "/e", "/f", "/g" }, seen);
    }

    [Fact]
    public async Task Query_TimeAndSiteAndFilter()
    {
        var resp = await _query.ExecuteAsync(new QueryRequest
        {
            Limit = 100,
            From = "2026-12-20 00:00:00",
            To = "2026-12-20 23:59:59",
            Filter = new FilterGroup { Conditions = { new FilterCondition { Field = "status", Op = "gte", Value = "500" } } },
        }, CancellationToken.None);
        Assert.Equal(new[] { "/f", "/e" }, resp.Rows.Select(r => r.UriStem).ToArray());
    }

    [Fact]
    public async Task Query_InvalidCursorThrows()
    {
        var cursor = QueryService.EncodeCursor(Path.Combine(_dir, "gone.log"), 1, "desc");
        await Assert.ThrowsAsync<QueryException>(() => _query.ExecuteAsync(new QueryRequest { Cursor = cursor }, CancellationToken.None));
    }

    [Fact]
    public async Task Aggregate_ComputesStatsAndStatusCounts()
    {
        var agg = await _query.AggregateAsync(new QueryRequest(), CancellationToken.None);
        Assert.Equal(7, agg.Total);
        Assert.Equal(2, agg.Status2xx);
        Assert.Equal(1, agg.Status3xx);
        Assert.Equal(1, agg.Status4xx);
        Assert.Equal(3, agg.Status5xx);
        Assert.Equal(0, agg.MalformedLines);
        Assert.Equal(3000, agg.TimeMaxMs);
        Assert.True(agg.ScanComplete);
        Assert.Equal(7, agg.TopUrls.Count); // 7 个不同 URL
        Assert.Contains(agg.TopUrls, x => x.Key == "/g");
        Assert.Equal(7, agg.Timeline.Count); // UTC 时区下每天每条的分钟各不同？实际上 7 条分布在不同分钟
    }

    [Fact]
    public async Task Aggregate_AppliesFilter()
    {
        var agg = await _query.AggregateAsync(new QueryRequest
        {
            Filter = new FilterGroup { Conditions = { new FilterCondition { Field = "status_class", Op = "eq", Value = "5xx" } } },
        }, CancellationToken.None);
        Assert.Equal(3, agg.Total);
        Assert.Equal(3, agg.Status5xx);
        Assert.Equal(0, agg.Status2xx);
    }

    [Fact]
    public async Task Stream_ReturnsAllMatching()
    {
        var list = new List<string>();
        await foreach (var e in _query.StreamAsync(new QueryRequest(), CancellationToken.None))
            list.Add(e.UriStem);
        Assert.Equal(7, list.Count);
        Assert.Equal("/g", list[0]);
    }

    [Fact]
    public async Task ForwardAndReverseReaders_MatchFileContents()
    {
        var big = Path.Combine(_dir, "big.log");
        var lines = Enumerable.Range(0, 3000).Select(i => $"2026-12-20 10:00:00 10.0.0.1 GET /p{i} - 80 - 1.1.1.1 UA - 200 0 0 {i} example.com").ToList();
        File.WriteAllText(big, Fields + string.Join("\n", lines) + "\n");
        var forward = LineReaders.ReadForward(big, 0, 65536, CancellationToken.None).Select(l => l.Text).Where(t => !t.StartsWith('#')).ToList();
        Assert.Equal(3000, forward.Count);
        Assert.Equal("/p0", ExtractPath(forward[0]));
        Assert.Equal("/p2999", ExtractPath(forward[^1]));
        var reverse = LineReaders.ReadReverse(big, null, 65536, CancellationToken.None).Select(l => l.Text).Where(t => !t.StartsWith('#')).ToList();
        Assert.Equal(3000, reverse.Count);
        Assert.Equal("/p2999", ExtractPath(reverse[0]));
        Assert.Equal("/p0", ExtractPath(reverse[^1]));
    }

    [Fact]
    public void ReverseReader_IgnoresIncompleteTrailingLine()
    {
        var p = Path.Combine(_dir, "partial.log");
        File.WriteAllText(p, "a\nb\nc-partial");
        var lines = LineReaders.ReadReverse(p, null, 65536, CancellationToken.None).Select(l => l.Text).ToList();
        Assert.Equal(new[] { "b", "a" }, lines);
    }

    private static string ExtractPath(string line)
    {
        var parts = line.Split(' ');
        return parts[4];
    }
}
