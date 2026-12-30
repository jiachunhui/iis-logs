using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using IisLogs.Config;
using IisLogs.Logs;
using IisLogs.Query;

namespace IisLogs.Tests;

/// <summary>端到端验证：非法请求统计进入聚合结果，并在快照（磁盘缓存）往返中保持一致。</summary>
[Collection("Threat")]
public class ThreatAggregateTests : IDisposable
{
    private readonly string _dir;
    private readonly AppConfig _cfg;
    private readonly QueryService _query;

    private const string Fields = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken cs-host\n";

    public ThreatAggregateTests()
    {
        _dir = Path.Combine(Path.GetTempPath(), "iislogs-threat-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_dir);
        File.WriteAllText(Path.Combine(_dir, "u_ex250101.log"),
            "#Software: IIS 10.0\n#Version: 1.0\n" + Fields + string.Join("\n", new[]
            {
                "2025-01-01 10:00:00 10.0.0.1 GET /item id=1+union+select+1,2,3+from+users 80 - 2.2.2.2 UA1 - 200 0 0 10 example.com",
                "2025-01-01 10:00:01 10.0.0.1 GET /search q=%3Cscript%3Ealert(1)%3C%2fscript%3E 80 - 2.2.2.2 UA1 - 200 0 0 10 example.com",
                "2025-01-01 10:00:02 10.0.0.1 GET /download ..%2f..%2fwindows%2fwin.ini 80 - 3.3.3.3 UA2 - 404 0 0 10 example.com",
                "2025-01-01 10:00:03 10.0.0.1 GET /index.html - 80 - 4.4.4.4 Mozilla/5.0+Chrome/120 - 200 0 0 10 example.com",
                "2025-01-01 10:00:04 10.0.0.1 GET /api/list page=1&size=20 80 - 4.4.4.4 Mozilla/5.0+Chrome/120 - 200 0 0 10 example.com",
            }) + "\n", Encoding.UTF8);
        _cfg = new AppConfig { IisConfigPath = "none.xml", LogDirs = new List<string> { _dir }, TimeZone = "UTC" };
        _cfg.Query.FileCacheSeconds = 0;
        _cfg.Query.ScanConcurrency = 1;
        var catalog = new CatalogService(() => _cfg);
        _query = new QueryService(catalog, () => _cfg);
    }

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    [Fact]
    public async Task Aggregate_CountsThreats_And_TopAttackers()
    {
        var agg = await _query.AggregateAsync(new QueryRequest(), CancellationToken.None);
        Assert.Equal(5, agg.Total);
        Assert.Equal(3, agg.ThreatCount);
        Assert.Contains(agg.ThreatCategories, c => c.Key == "sqli" && c.Count == 1);
        Assert.Contains(agg.ThreatCategories, c => c.Key == "xss" && c.Count == 1);
        Assert.Contains(agg.ThreatCategories, c => c.Key == "traversal" && c.Count == 1);
        var attacker = agg.TopThreatIps.First(x => x.Ip == "2.2.2.2");
        Assert.Equal(2, attacker.ThreatCount);
        Assert.Contains(agg.Timeline, t => t.Threat > 0);
        // sqli(200)+xss(200) 归 2xx，traversal(404) 归 4xx
        Assert.Equal(2, agg.Threat2xx);
        Assert.Equal(1, agg.Threat4xx);
        Assert.Equal(0, agg.Threat5xx);
        // 2xx 的注入/跨站进高危 URL 列表；404 的穿越不进
        Assert.Contains(agg.ThreatSuccessUrls, u => u.Status == 200 && u.Category == "sqli");
        Assert.DoesNotContain(agg.ThreatSuccessUrls, u => u.Category == "traversal");
    }

    [Fact]
    public async Task Threats_VisibleInRowDetail()
    {
        var resp = await _query.ExecuteAsync(new QueryRequest
        {
            Limit = 100,
            Filter = new FilterGroup { Conditions = { new FilterCondition { Field = "is_threat", Op = "eq", Value = "true" } } },
        }, CancellationToken.None);
        Assert.Equal(3, resp.Rows.Count);
        Assert.All(resp.Rows, r => Assert.True(r.IsThreat));
        Assert.Contains(resp.Rows, r => r.ThreatLabel.Length > 0 && r.ThreatSeverity.Length > 0);
    }

    [Fact]
    public void SnapshotRoundTrip_PreservesThreats()
    {
        var acc = new AggregateAccumulator("UTC");
        acc.Add(new LogEntry { Timestamp = new DateTime(2025, 1, 1, 10, 0, 0, DateTimeKind.Utc), UriStem = "/item", UriQuery = "id=1+union+select+1", ClientIp = "2.2.2.2", Method = "GET", Status = 200 });
        acc.Add(new LogEntry { Timestamp = new DateTime(2025, 1, 1, 10, 0, 0, DateTimeKind.Utc), UriStem = "/search", UriQuery = "q=%3Cscript%3Ealert(1)", ClientIp = "2.2.2.2", Method = "GET", Status = 200 });
        acc.Add(new LogEntry { Timestamp = new DateTime(2025, 1, 1, 10, 0, 0, DateTimeKind.Utc), UriStem = "/ok", ClientIp = "4.4.4.4", Method = "GET", Status = 200 });

        // 走一遍磁盘快照用的 JSON 序列化，确认新字段能正确往返
        var json = JsonSerializer.SerializeToUtf8Bytes(acc.ExportSnapshot());
        var snap = JsonSerializer.Deserialize<FileStatsSnapshot>(json)!;
        var restored = AggregateAccumulator.FromSnapshot(snap, "UTC");
        var res = restored.Build(new QueryService.ScanState { Lines = 3, Complete = true }, new ConcurrentBag<string>(), "UTC");

        Assert.Equal(2, res.ThreatCount);
        Assert.Contains(res.ThreatCategories, c => c.Key == "sqli");
        Assert.Contains(res.ThreatCategories, c => c.Key == "xss");
        Assert.Equal(2, res.TopThreatIps.First(x => x.Ip == "2.2.2.2").ThreatCount);
        Assert.Contains(res.Timeline, t => t.Threat == 2);
        Assert.Equal(2, res.ThreatSuccessUrls.Count); // 2xx 注入+跨站经快照往返保留
    }
}
