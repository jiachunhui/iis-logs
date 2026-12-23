using System.Text;
using IisLogs.Logs;

namespace IisLogs.Tests;

public class LineDecoderTests
{
    [Fact]
    public void Utf8DecodesNormally()
    {
        var bytes = Encoding.UTF8.GetBytes("/tag/中文路径?page=2");
        Assert.Equal("/tag/中文路径?page=2", LineDecoder.Decode(bytes, 0, bytes.Length));
    }

    [Fact]
    public void GbkBytesFallbackToGb18030()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        var gbk = Encoding.GetEncoding("GB18030");
        var raw = gbk.GetBytes("2026-12-22 18:29:49 10.0.0.5 GET /tag/中文路径?page=33 443 - 1.2.3.4 UA - 200 0 0 10 host");
        var text = LineDecoder.Decode(raw, 0, raw.Length);
        Assert.Contains("/tag/中文路径?page=33", text);
        Assert.DoesNotContain("\uFFFD", text);
    }

    [Fact]
    public void ReaderHandlesGbkLogLineEndToEnd()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        var gbk = Encoding.GetEncoding("GB18030");
        var dir = Path.Combine(Path.GetTempPath(), "iislogs-gbk-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "u_ex261222.log");
            var header = Encoding.UTF8.GetBytes("#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken cs-host\n");
            var line = gbk.GetBytes("2026-12-22 18:29:49 10.0.0.5 GET /tag/中文路径?page=33 443 - 1.2.3.4 UA - 200 0 0 10 host\n");
            using (var fs = File.Create(path))
            {
                fs.Write(header);
                fs.Write(line);
            }
            var forward = LineReaders.ReadForward(path, 0, 65536, CancellationToken.None).Select(l => l.Text).ToList();
            Assert.Contains(forward, t => t.Contains("/tag/中文路径?page=33"));
            var reverse = LineReaders.ReadReverse(path, null, 65536, CancellationToken.None).Select(l => l.Text).ToList();
            Assert.Contains(reverse, t => t.Contains("/tag/中文路径?page=33"));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Utf8QueryPercentEncodedStillWorks()
    {
        var bytes = Encoding.UTF8.GetBytes("/tag/%E4%B8%AD%E6%96%87?page=1");
        Assert.Equal("/tag/%E4%B8%AD%E6%96%87?page=1", LineDecoder.Decode(bytes, 0, bytes.Length));
    }

    [Fact]
    public void FilterDecodeUrl_HandlesUtf8AndGbkPercentEncoding()
    {
        var f = new IisLogs.Logs.LogEntry { UriStem = "/tag/%E4%B8%AD%E6%96%87", UriQuery = "q=%D6%D0%CE%C4" };
        var group = new IisLogs.Query.FilterGroup
        {
            Conditions =
            {
                new IisLogs.Query.FilterCondition { Field = "uri_stem", Op = "contains", Value = "中文" },
                new IisLogs.Query.FilterCondition { Field = "uri_query", Op = "contains", Value = "中文" },
            },
        };
        var compiled = IisLogs.Query.FilterCompiler.Compile(group, null, decodeUrl: true, null, null);
        Assert.True(compiled.Matches(f));
    }
}
