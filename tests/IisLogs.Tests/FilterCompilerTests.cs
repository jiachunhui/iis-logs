using IisLogs.Logs;
using IisLogs.Query;

namespace IisLogs.Tests;

public class FilterCompilerTests
{
    private static LogEntry Make(Action<LogEntry>? cfg = null)
    {
        var e = new LogEntry
        {
            Timestamp = new DateTime(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc),
            Site = "站点A",
            Method = "GET",
            UriStem = "/api/items",
            UriQuery = "id=1&name=%E4%B8%AD%E6%96%87",
            Status = 500,
            TimeTakenMs = 1500,
            ClientIp = "1.2.3.4",
            UserAgent = "Mozilla/5.0",
            BytesSent = 100,
            Port = 443,
            Extra = new Dictionary<string, string> { ["x-forwarded-for"] = "9.9.9.9" },
        };
        cfg?.Invoke(e);
        return e;
    }

    private static bool Eval(FilterGroup g, LogEntry e, string? search = null, bool decode = false)
        => FilterCompiler.Compile(g, search, decode, null, null).Matches(e);

    private static FilterGroup G(params FilterCondition[] conds) => new() { Logic = "and", Conditions = conds.ToList() };
    private static FilterCondition C(string field, string op, string? value = null, List<string>? values = null)
        => new() { Field = field, Op = op, Value = value, Values = values };

    [Theory]
    [InlineData("status", "eq", "500", true)]
    [InlineData("status", "eq", "404", false)]
    [InlineData("status", "ne", "404", true)]
    [InlineData("status", "gte", "500", true)]
    [InlineData("status", "gt", "500", false)]
    [InlineData("status", "lt", "600", true)]
    [InlineData("time_taken", "gt", "1000", true)]
    [InlineData("time_taken", "lte", "1000", false)]
    public void NumberOperators(string field, string op, string value, bool expected)
    {
        Assert.Equal(expected, Eval(G(C(field, op, value)), Make()));
    }

    [Theory]
    [InlineData("method", "eq", "get", true)]
    [InlineData("uri_stem", "contains", "/API", true)]
    [InlineData("uri_stem", "starts_with", "/api", true)]
    [InlineData("uri_stem", "ends_with", "items", true)]
    [InlineData("uri_stem", "not_contains", "orders", true)]
    [InlineData("client_ip", "regex", @"^\d+\.\d+\.\d+\.\d+$", true)]
    [InlineData("client_ip", "regex", @"^10\.", false)]
    [InlineData("username", "missing", null, true)]
    [InlineData("client_ip", "exists", null, true)]
    public void StringOperators(string field, string op, string? value, bool expected)
    {
        Assert.Equal(expected, Eval(G(C(field, op, value)), Make()));
    }

    [Fact]
    public void StatusClassAndInList()
    {
        Assert.True(Eval(G(C("status_class", "eq", "5xx")), Make()));
        Assert.False(Eval(G(C("status_class", "eq", "4xx")), Make()));
        Assert.True(Eval(G(C("method", "in", values: new List<string> { "POST", "GET" })), Make()));
        Assert.False(Eval(G(C("method", "not_in", values: new List<string> { "GET" })), Make()));
        Assert.True(Eval(G(C("status", "in", values: new List<string> { "404", "500" })), Make()));
    }

    [Fact]
    public void OrAndNestedGroups()
    {
        var g = new FilterGroup
        {
            Logic = "or",
            Conditions = { C("status", "eq", "404") },
            Groups = { G(C("method", "eq", "GET"), C("time_taken", "gt", "1000")) },
        };
        Assert.True(Eval(g, Make()));
        var g2 = new FilterGroup
        {
            Logic = "or",
            Conditions = { C("status", "eq", "404") },
            Groups = { G(C("method", "eq", "POST"), C("time_taken", "gt", "1000")) },
        };
        Assert.False(Eval(g2, Make()));
    }

    [Fact]
    public void ExtendedFieldAndAliases()
    {
        Assert.True(Eval(G(C("x-forwarded-for", "eq", "9.9.9.9")), Make()));
        Assert.True(Eval(G(C("sc-status", "eq", "500")), Make()));
        Assert.True(Eval(G(C("c-ip", "eq", "1.2.3.4")), Make()));
    }

    [Fact]
    public void UrlDecodeOption()
    {
        Assert.False(Eval(G(C("uri_query", "contains", "中文")), Make(), decode: false));
        Assert.True(Eval(G(C("uri_query", "contains", "中文")), Make(), decode: true));
        Assert.True(Eval(G(C("url", "contains", "name=中文")), Make(), decode: true));
    }

    [Fact]
    public void SearchMatchesAcrossFields()
    {
        Assert.True(Eval(new FilterGroup(), Make(), search: "items"));
        Assert.True(Eval(new FilterGroup(), Make(), search: "1.2.3.4"));
        Assert.True(Eval(new FilterGroup(), Make(), search: "500"));
        Assert.False(Eval(new FilterGroup(), Make(), search: "not-exists"));
    }

    [Fact]
    public void InvalidRegexOrNumberThrowsFilterException()
    {
        Assert.Throws<FilterException>(() => FilterCompiler.Compile(G(C("client_ip", "regex", "(")), null, false, null, null));
        Assert.Throws<FilterException>(() => FilterCompiler.Compile(G(C("status", "gt", "abc")), null, false, null, null));
    }

    [Fact]
    public void TimeRangeFilter()
    {
        var e = Make();
        var from = new DateTimeOffset(2026, 12, 20, 9, 0, 0, TimeSpan.Zero);
        var to = new DateTimeOffset(2026, 12, 20, 11, 0, 0, TimeSpan.Zero);
        Assert.True(FilterCompiler.Compile(new FilterGroup(), null, false, from, to).Matches(e));
        Assert.False(FilterCompiler.Compile(new FilterGroup(), null, false, to, null).Matches(e));
        Assert.True(FilterCompiler.Compile(G(C("timestamp", "gte", "2026-12-20T09:00:00Z")), null, false, null, null).Matches(e));
    }
}
