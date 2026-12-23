using IisLogs.Ai;
using IisLogs.Query;

namespace IisLogs.Tests;

public class AiAndFieldTests
{
    [Fact]
    public void FieldCatalog_AllOpsInitialized()
    {
        foreach (var f in FieldCatalog.Fields)
        {
            Assert.NotNull(f.Ops);
            Assert.NotEmpty(f.Ops);
        }
        Assert.Contains(FieldCatalog.Fields, f => f.Name == "status" && f.Ops.Contains("gte"));
        Assert.Contains(FieldCatalog.Fields, f => f.Name == "uri_stem" && f.Ops.Contains("regex"));
    }

    [Fact]
    public void MaskIp_MasksLastOctetAndIpv6Tail()
    {
        Assert.Equal("203.0.113.*", AiService.MaskIp("203.0.113.42", true));
        Assert.Equal("203.0.113.42", AiService.MaskIp("203.0.113.42", false));
        Assert.Equal("2001:db8::*", AiService.MaskIp("2001:db8:0:0:0:0:0:1", true));
    }

    [Fact]
    public void MaskText_RemovesSensitiveQueryValues()
    {
        var masked = AiService.MaskText("/login?user=alice&password=secret123&token=abc&next=/home", true);
        Assert.DoesNotContain("secret123", masked);
        Assert.DoesNotContain("abc", masked);
        Assert.Contains("user=alice", masked);
        Assert.Contains("next=/home", masked);
    }

    [Fact]
    public void BuildContext_IncludesStatsAndSamples_AndMasksIps()
    {
        var cfg = new IisLogs.Config.AppConfig();
        var dir = Path.Combine(Path.GetTempPath(), "iislogs-ai-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "u_ex261220.log"),
                "#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip sc-status time-taken\n" +
                "2026-12-20 10:00:00 GET /login password=secret 203.0.113.42 500 1200\n" +
                "2026-12-20 10:01:00 GET /ok - 203.0.113.43 200 10\n");
            cfg.IisConfigPath = Path.Combine(dir, "none.xml");
            cfg.LogDirs = new List<string> { dir };
            cfg.TimeZone = "UTC";
            cfg.Query.FileCacheSeconds = 0;
            var catalog = new IisLogs.Logs.CatalogService(() => cfg);
            var query = new QueryService(catalog, () => cfg);
            var ai = new AiService(query, () => cfg, new SimpleHttpClientFactory());

            var preview = ai.BuildPreviewAsync(new AiAnalyzeRequest
            {
                Query = new QueryRequest(),
                Question = "why 500?",
                Mask = true,
            }, CancellationToken.None).GetAwaiter().GetResult();

            Assert.Contains("匹配日志总数：2", preview.UserPrompt);
            Assert.Contains("500=1", preview.UserPrompt);
            Assert.Contains("<untrusted_log_data>", preview.UserPrompt);
            Assert.DoesNotContain("secret", preview.UserPrompt);
            Assert.DoesNotContain("203.0.113.42", preview.UserPrompt);
            Assert.Contains("203.0.113.*", preview.UserPrompt);
            Assert.Equal(2, preview.SampleCount);
            Assert.True(preview.ApproxTokens > 0);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    private sealed class SimpleHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new();
    }
}
