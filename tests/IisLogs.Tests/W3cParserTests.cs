using System.Text;
using IisLogs.Config;
using IisLogs.Logs;
using IisLogs.Query;

namespace IisLogs.Tests;

public class W3cParserTests
{
    private const string Header = "#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: 2026-12-20 00:00:00\n#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken\n";

    [Fact]
    public void ParseHeader_ExtractsFieldsAndOffset()
    {
        var path = Path.Combine(Path.GetTempPath(), "iislogs-test-" + Guid.NewGuid().ToString("N") + ".log");
        File.WriteAllText(path, Header + "2026-12-20 01:02:03 10.0.0.1 GET /index.html - 80 - 1.2.3.4 Mozilla/5.0 - 200 0 0 15\n", Encoding.UTF8);
        try
        {
            var meta = W3cParser.ParseHeader(path);
            Assert.Equal(15, meta.Fields.Length);
            Assert.Equal("date", meta.Fields[0]);
            Assert.Equal("time-taken", meta.Fields[14]);
            Assert.Equal("2026-12-20", meta.FileDate);
            Assert.True(meta.HeaderEndOffset > 0);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void ParseLine_ParsesAllFieldsAndMissingValues()
    {
        var fields = W3cParser.ParseFieldsLine("#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken cs-host");
        var map = new FieldMap(fields);
        var line = "2026-12-20 01:02:03 10.0.0.1 GET /api/items a=1&b=2 443 - 1.2.3.4 Mozilla/5.0+Test https://example.com/ 502 3 0 1234 example.com";
        var pr = W3cParser.ParseLine(line, map, "站点A", new DateOnly(2026, 12, 20));
        Assert.NotNull(pr.Entry);
        var e = pr.Entry!;
        Assert.Equal(new DateTime(2026, 12, 20, 1, 2, 3, DateTimeKind.Utc), e.Timestamp);
        Assert.Equal("GET", e.Method);
        Assert.Equal("/api/items", e.UriStem);
        Assert.Equal("a=1&b=2", e.UriQuery);
        Assert.Equal(443, e.Port);
        Assert.Equal("", e.Username);
        Assert.Equal(502, e.Status);
        Assert.Equal(3, e.SubStatus);
        Assert.Equal(1234, e.TimeTakenMs);
        Assert.Equal("example.com", e.Host);
        Assert.Equal("/api/items?a=1&b=2", e.Url);
    }

    [Fact]
    public void ParseLine_QuotedValuesAndBom()
    {
        var fields = W3cParser.ParseFieldsLine("#Fields: date time cs-uri-stem cs(User-Agent) sc-status");
        var map = new FieldMap(fields);
        var line = "\uFEFF2026-12-20 01:02:03 /a \"Agent With Space\" 200";
        var pr = W3cParser.ParseLine(line, map, "s", new DateOnly(2026, 12, 20));
        Assert.NotNull(pr.Entry);
        Assert.Equal("Agent With Space", pr.Entry!.UserAgent);
    }

    [Fact]
    public void ParseLine_MalformedLineReturnsNull()
    {
        var map = new FieldMap(W3cParser.ParseFieldsLine("#Fields: date time cs-uri-stem sc-status"));
        var pr = W3cParser.ParseLine("2026-12-20 01:02:03 /a", map, "s", new DateOnly(2026, 12, 20));
        Assert.Null(pr.Entry);
        Assert.True(pr.Malformed);
    }

    [Fact]
    public void ParseLine_UpdatesFieldsOnMidFileHeader()
    {
        var map = new FieldMap(W3cParser.ParseFieldsLine("#Fields: date time cs-uri-stem sc-status"));
        var pr = W3cParser.ParseLine("#Fields: date time cs-uri-stem sc-status time-taken", map, "s", new DateOnly(2026, 12, 20));
        Assert.True(pr.IsHeader);
        Assert.NotNull(pr.NewFields);
        var map2 = new FieldMap(pr.NewFields!);
        var pr2 = W3cParser.ParseLine("2026-12-20 01:02:03 /a 200 55", map2, "s", new DateOnly(2026, 12, 20));
        Assert.Equal(55, pr2.Entry!.TimeTakenMs);
    }

    [Fact]
    public void FileDate_ParsedFromName()
    {
        Assert.Equal(new DateOnly(2026, 12, 21), W3cParser.DateFromFileName("u_ex261221.log"));
        Assert.Null(W3cParser.DateFromFileName("random.log"));
    }
}
