using System.Text;
using IisLogs.Config;
using IisLogs.Logs;
using IisLogs.Query;

namespace IisLogs.Tests;

public class FileStatsIndexTests : IDisposable
{
    private readonly string _dir;
    private readonly string _indexDir;
    private readonly AppConfig _cfg;
    private readonly CatalogService _catalog;
    private readonly FileStatsIndex _index;
    private readonly QueryService _query;

    private const string Fields = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken cs-host\n";

    public FileStatsIndexTests()
    {
        _dir = Path.Combine(Path.GetTempPath(), "iislogs-idx-" + Guid.NewGuid().ToString("N"));
        _indexDir = Path.Combine(_dir, "index");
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
        });
        WriteLog("u_ex261221.log", new[]
        {
            "2026-12-21 10:00:00 10.0.0.1 GET /f - 80 - 1.1.1.3 UA3 - 500 0 0 1800 example.com",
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
        _index = new FileStatsIndex(_indexDir);
        _query = new QueryService(_catalog, () => _cfg, null, _index);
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
    public async Task Aggregate_ReusesIndexForUnchangedFiles_AndMatchesFreshScan()
    {
        var fresh = new QueryService(_catalog, () => _cfg);
        var expected = await fresh.AggregateAsync(new QueryRequest(), CancellationToken.None);

        var first = await _query.AggregateAsync(new QueryRequest(), CancellationToken.None);
        Assert.Equal(expected.Total, first.Total);
        Assert.Equal(expected.Status5xx, first.Status5xx);
        Assert.True(first.IndexMissFiles >= 2);
        Assert.True(Directory.EnumerateFiles(_indexDir, "*.json.gz").Any());

        var second = await _query.AggregateAsync(new QueryRequest(), CancellationToken.None);
        Assert.Equal(expected.Total, second.Total);
        Assert.Equal(expected.Status4xx, second.Status4xx);
        Assert.Equal(expected.Status5xx, second.Status5xx);
        Assert.Equal(expected.TopUrls.Count, second.TopUrls.Count);
        Assert.Equal(expected.Timeline.Count, second.Timeline.Count);
        Assert.Equal(expected.UniqueIps, second.UniqueIps);
        Assert.True(second.IndexHitFiles >= 2);
    }

    [Fact]
    public async Task Aggregate_InvalidatesIndexWhenFileChanges()
    {
        await _query.AggregateAsync(new QueryRequest(), CancellationToken.None);

        WriteLog("u_ex261219.log", new[]
        {
            "2026-12-19 10:00:00 10.0.0.1 GET /a - 80 - 1.1.1.1 UA1 - 200 0 0 10 example.com",
            "2026-12-19 10:03:00 10.0.0.1 GET /new - 80 - 1.1.1.9 UA9 - 200 0 0 10 example.com",
        });

        _catalog.GetSnapshot(force: true);
        var agg = await _query.AggregateAsync(new QueryRequest(), CancellationToken.None);
        Assert.Contains(agg.TopUrls, u => u.Key == "/new");
        Assert.DoesNotContain(agg.TopUrls, u => u.Key == "/b");
        Assert.True(agg.IndexMissFiles >= 1);
    }

    [Fact]
    public async Task Aggregate_DoesNotUseIndexWhenFilterPresent()
    {
        await _query.AggregateAsync(new QueryRequest(), CancellationToken.None);

        var agg = await _query.AggregateAsync(new QueryRequest
        {
            Filter = new FilterGroup
            {
                Logic = "and",
                Conditions = { new FilterCondition { Field = "status", Op = "gte", Value = "500" } },
            },
        }, CancellationToken.None);
        Assert.Equal(0, agg.IndexHitFiles);
        Assert.Equal(3, agg.Total);
    }

    [Fact]
    public async Task Aggregate_RejectsSnapshotWhenTimeZoneChanges()
    {
        await _query.AggregateAsync(new QueryRequest(), CancellationToken.None);
        var before = await _query.AggregateAsync(new QueryRequest(), CancellationToken.None);
        Assert.True(before.IndexHitFiles >= 2);

        _cfg.TimeZone = "Asia/Shanghai";
        var after = await _query.AggregateAsync(new QueryRequest(), CancellationToken.None);
        Assert.Equal(0, after.IndexHitFiles);
        Assert.Equal(before.Total, after.Total);
    }
}
