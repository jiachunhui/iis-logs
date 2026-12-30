using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using IisLogs.Geo;
using IisLogs.Logs;

namespace IisLogs.Query;

public sealed class FilterCondition
{
    public string Field { get; set; } = "";
    public string Op { get; set; } = "eq";
    public string? Value { get; set; }
    public List<string>? Values { get; set; }
}

public sealed class FilterGroup
{
    public string Logic { get; set; } = "and";
    public List<FilterCondition> Conditions { get; set; } = new();
    public List<FilterGroup> Groups { get; set; } = new();
}

public sealed class FilterException : Exception
{
    public FilterException(string message) : base(message) { }
}

public sealed record FieldDef(string Name, string Label, string Type, string[] Ops);

public static class FieldCatalog
{
    private static readonly string[] StringOps =
        { "eq", "ne", "contains", "not_contains", "starts_with", "ends_with", "regex", "not_regex", "in", "not_in", "exists", "missing" };

    private static readonly string[] NumberOps =
        { "eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "exists", "missing" };

    public static readonly FieldDef[] Fields =
    {
        new("timestamp", "时间", "time", new[] { "gte", "lte", "gt", "lt" }),
        new("site", "站点", "string", StringOps),
        new("status", "状态码", "number", NumberOps),
        new("status_class", "状态分类", "string", new[] { "eq", "ne", "in", "not_in" }),
        new("method", "方法", "string", StringOps),
        new("uri_stem", "URL 路径", "string", StringOps),
        new("uri_query", "查询字符串", "string", StringOps),
        new("url", "完整 URL", "string", StringOps),
        new("client_ip", "客户端 IP", "string", StringOps),
        new("client_location", "IP 归属地", "string", StringOps),
        new("bot_category", "客户端类型", "string", new[] { "eq", "ne", "in", "not_in", "exists", "missing" }),
        new("bot_name", "爬虫/客户端名称", "string", StringOps),
        new("is_bot", "是否非浏览器", "string", new[] { "eq", "ne" }),
        new("is_threat", "是否非法请求", "string", new[] { "eq", "ne" }),
        new("threat_category", "威胁类型", "string", new[] { "eq", "ne", "contains", "in", "not_in", "exists", "missing" }),
        new("threat_severity", "威胁等级", "string", new[] { "eq", "ne", "in", "not_in" }),
        new("server_ip", "服务器 IP", "string", StringOps),
        new("username", "用户名", "string", StringOps),
        new("user_agent", "User-Agent", "string", StringOps),
        new("referer", "Referer", "string", StringOps),
        new("host", "Host", "string", StringOps),
        new("port", "端口", "number", NumberOps),
        new("time_taken", "耗时(ms)", "number", NumberOps),
        new("bytes_sent", "发送字节", "number", NumberOps),
        new("bytes_received", "接收字节", "number", NumberOps),
        new("substatus", "子状态码", "number", NumberOps),
        new("win32_status", "Win32 状态码", "number", NumberOps),
        new("protocol", "协议版本", "string", StringOps),
    };

    private static readonly Dictionary<string, string> Aliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["datetime"] = "timestamp", ["time"] = "timestamp", ["date"] = "timestamp",
        ["s-ip"] = "server_ip", ["serverip"] = "server_ip",
        ["cs-method"] = "method",
        ["cs-uri-stem"] = "uri_stem", ["uri"] = "uri_stem", ["path"] = "uri_stem",
        ["cs-uri-query"] = "uri_query", ["query"] = "uri_query", ["querystring"] = "uri_query",
        ["s-port"] = "port",
        ["cs-username"] = "username", ["user"] = "username",
        ["c-ip"] = "client_ip", ["clientip"] = "client_ip", ["ip"] = "client_ip",
        ["ip_location"] = "client_location", ["location"] = "client_location", ["归属地"] = "client_location",
        ["client_type"] = "bot_category", ["bot"] = "bot_category", ["botcategory"] = "bot_category",
        ["botname"] = "bot_name", ["isbot"] = "is_bot", ["is-bot"] = "is_bot",
        ["isthreat"] = "is_threat", ["is-threat"] = "is_threat", ["threat"] = "threat_category",
        ["threattype"] = "threat_category", ["threat_cat"] = "threat_category", ["threatcategory"] = "threat_category",
        ["threatseverity"] = "threat_severity", ["severity"] = "threat_severity",
        ["非法"] = "is_threat", ["攻击"] = "threat_category",
        ["cs(user-agent)"] = "user_agent", ["useragent"] = "user_agent", ["ua"] = "user_agent",
        ["cs(referer)"] = "referer", ["referrer"] = "referer",
        ["sc-status"] = "status", ["code"] = "status",
        ["sc-substatus"] = "substatus",
        ["sc-win32-status"] = "win32_status",
        ["time-taken"] = "time_taken", ["timetaken"] = "time_taken", ["duration"] = "time_taken",
        ["sc-bytes"] = "bytes_sent", ["bytessent"] = "bytes_sent",
        ["cs-bytes"] = "bytes_received", ["bytesreceived"] = "bytes_received",
        ["cs-host"] = "host", ["domain"] = "host",
        ["cs-version"] = "protocol",
        ["full_url"] = "url", ["fullurl"] = "url",
        ["statusclass"] = "status_class", ["status-code-class"] = "status_class",
    };

    public static string Normalize(string field)
    {
        var f = (field ?? "").Trim();
        return Aliases.TryGetValue(f, out var a) ? a : f.ToLowerInvariant();
    }
}

public sealed class CompiledFilter
{
    public Func<LogEntry, bool> Predicate { get; }
    public string Description { get; }

    public CompiledFilter(Func<LogEntry, bool> predicate, string description)
    {
        Predicate = predicate;
        Description = description;
    }

    public bool Matches(LogEntry e) => Predicate(e);
}

public static class FilterCompiler
{
    private static readonly RegexOptions RegexOpts = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled;

    public static CompiledFilter Compile(FilterGroup? group, string? search, bool decodeUrl, DateTimeOffset? from, DateTimeOffset? to, IpGeoService? geo = null)
    {
        var parts = new List<Func<LogEntry, bool>>();

        if (from.HasValue)
        {
            var f = from.Value.UtcDateTime;
            parts.Add(e => e.Timestamp >= f);
        }
        if (to.HasValue)
        {
            var t = to.Value.UtcDateTime;
            parts.Add(e => e.Timestamp <= t);
        }

        if (group != null)
            parts.Add(CompileGroup(group, decodeUrl, geo));

        if (!string.IsNullOrWhiteSpace(search))
        {
            var s = search.Trim();
            parts.Add(e => MatchesSearch(e, s, geo));
        }

        Func<LogEntry, bool> pred = e =>
        {
            for (int i = 0; i < parts.Count; i++)
                if (!parts[i](e)) return false;
            return true;
        };
        return new CompiledFilter(pred, Describe(group, search));
    }

    private static Func<LogEntry, bool> CompileGroup(FilterGroup group, bool decodeUrl, IpGeoService? geo)
    {
        var items = new List<Func<LogEntry, bool>>();
        foreach (var c in group.Conditions ?? new())
        {
            if (c == null || string.IsNullOrWhiteSpace(c.Field)) continue;
            items.Add(CompileCondition(c, decodeUrl, geo));
        }
        foreach (var g in group.Groups ?? new())
        {
            if (g == null) continue;
            items.Add(CompileGroup(g, decodeUrl, geo));
        }
        if (items.Count == 0) return _ => true;
        var isOr = string.Equals(group.Logic, "or", StringComparison.OrdinalIgnoreCase);
        if (isOr)
        {
            var arr = items.ToArray();
            return e =>
            {
                foreach (var p in arr) if (p(e)) return true;
                return false;
            };
        }
        var arrAnd = items.ToArray();
        return e =>
        {
            foreach (var p in arrAnd) if (!p(e)) return false;
            return true;
        };
    }

    private static Func<LogEntry, bool> CompileCondition(FilterCondition c, bool decodeUrl, IpGeoService? geo)
    {
        var field = FieldCatalog.Normalize(c.Field);
        var op = (c.Op ?? "eq").Trim().ToLowerInvariant();
        var rawValue = c.Value ?? "";

        var def = FieldCatalog.Fields.FirstOrDefault(f => f.Name == field);
        var kind = def?.Type ?? "string"; // 未知字段按扩展字段（字符串）处理
        if (def == null && op is not ("eq" or "ne" or "contains" or "not_contains" or "starts_with" or "ends_with" or "regex" or "not_regex" or "in" or "not_in" or "exists" or "missing"))
            throw new FilterException($"字段 {c.Field} 是扩展字段，仅支持字符串运算");

        if (op is "regex" or "not_regex")
        {
            Regex rx;
            try { rx = new Regex(rawValue, RegexOpts, TimeSpan.FromMilliseconds(300)); }
            catch (Exception ex) { throw new FilterException($"正则表达式无效：{ex.Message}"); }
            var getter = StringGetter(field, decodeUrl, geo);
            return op == "regex"
                ? e => { try { return rx.IsMatch(getter(e)); } catch (RegexMatchTimeoutException) { return false; } }
                : e => { try { return !rx.IsMatch(getter(e)); } catch (RegexMatchTimeoutException) { return true; } };
        }

        if (op is "exists" or "missing")
        {
            var g = StringGetter(field, decodeUrl, geo);
            return op == "exists" ? e => !string.IsNullOrEmpty(g(e)) : e => string.IsNullOrEmpty(g(e));
        }

        if (kind is "number" or "time")
        {
            if (op is "in" or "not_in")
            {
                var vals = (c.Values ?? new()).Select(v => ParseComparable(kind, v)).ToArray();
                var numGetter = kind == "time" ? TimeGetter(field) : NumberGetter(field);
                return e =>
                {
                    var v = numGetter(e);
                    if (v == null) return op == "not_in";
                    bool found = vals.Any(x => x.HasValue && x.Value == v.Value);
                    return op == "in" ? found : !found;
                };
            }
            if (op is "eq" or "ne")
            {
                var v = ParseComparable(kind, rawValue);
                if (!v.HasValue) throw new FilterException($"值 {rawValue} 不是有效的{(kind == "time" ? "时间" : "数字")}");
                var getter = kind == "time" ? TimeGetter(field) : NumberGetter(field);
                return e =>
                {
                    var x = getter(e);
                    bool eq = x.HasValue && x.Value == v.Value;
                    return op == "eq" ? eq : !eq;
                };
            }
            if (op is "gt" or "gte" or "lt" or "lte")
            {
                var v = ParseComparable(kind, rawValue);
                if (!v.HasValue) throw new FilterException($"值 {rawValue} 不是有效的{(kind == "time" ? "时间" : "数字")}");
                var getter = kind == "time" ? TimeGetter(field) : NumberGetter(field);
                return op switch
                {
                    "gt" => e => { var x = getter(e); return x.HasValue && x.Value > v.Value; },
                    "gte" => e => { var x = getter(e); return x.HasValue && x.Value >= v.Value; },
                    "lt" => e => { var x = getter(e); return x.HasValue && x.Value < v.Value; },
                    _ => e => { var x = getter(e); return x.HasValue && x.Value <= v.Value; },
                };
            }
            throw new FilterException($"字段 {c.Field} 不支持运算符 {c.Op}");
        }

        // 字符串运算
        var sg = StringGetter(field, decodeUrl, geo);
        switch (op)
        {
            case "eq":
                return e => string.Equals(sg(e), rawValue, StringComparison.OrdinalIgnoreCase);
            case "ne":
                return e => !string.Equals(sg(e), rawValue, StringComparison.OrdinalIgnoreCase);
            case "contains":
                return e => sg(e).Contains(rawValue, StringComparison.OrdinalIgnoreCase);
            case "not_contains":
                return e => !sg(e).Contains(rawValue, StringComparison.OrdinalIgnoreCase);
            case "starts_with":
                return e => sg(e).StartsWith(rawValue, StringComparison.OrdinalIgnoreCase);
            case "ends_with":
                return e => sg(e).EndsWith(rawValue, StringComparison.OrdinalIgnoreCase);
            case "in":
            case "not_in":
            {
                var vals = (c.Values ?? new()) ?? new List<string>();
                var set = new HashSet<string>(vals, StringComparer.OrdinalIgnoreCase);
                return op == "in" ? e => set.Contains(sg(e)) : e => !set.Contains(sg(e));
            }
            default:
                throw new FilterException($"不支持的运算符 {c.Op}");
        }
    }

    private static long? ParseComparable(string kind, string value)
    {
        if (kind == "time")
        {
            if (DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dto))
                return dto.UtcTicks;
            return null;
        }
        return long.TryParse(value.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;
    }

    private static Func<LogEntry, long?> NumberGetter(string field) => field switch
    {
        "status" => e => e.Status,
        "port" => e => e.Port,
        "time_taken" => e => e.TimeTakenMs,
        "bytes_sent" => e => e.BytesSent,
        "bytes_received" => e => e.BytesReceived,
        "substatus" => e => e.SubStatus,
        "win32_status" => e => e.Win32Status,
        _ => _ => null,
    };

    private static Func<LogEntry, long?> TimeGetter(string field) => e => e.Timestamp.Ticks;

    private static Func<LogEntry, string> StringGetter(string field, bool decodeUrl, IpGeoService? geo = null)
    {
        return field switch
        {
            "timestamp" => e => e.Timestamp.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
            "site" => e => e.Site,
            "status" => e => e.Status?.ToString(CultureInfo.InvariantCulture) ?? "",
            "status_class" => e => e.StatusClass,
            "method" => e => e.Method,
            "uri_stem" => e => decodeUrl ? DecodeStem(e.UriStem) : e.UriStem,
            "uri_query" => e => decodeUrl ? DecodeQuery(e.UriQuery) : e.UriQuery,
            "url" => e => decodeUrl ? BuildUrl(DecodeStem(e.UriStem), DecodeQuery(e.UriQuery)) : e.Url,
            "client_ip" => e => e.ClientIp,
            "client_location" => e => geo?.GetLocation(e.ClientIp) ?? "",
            "bot_category" => e => BotDetector.ClassifyCached(e.UserAgent).Category,
            "bot_name" => e => BotDetector.ClassifyCached(e.UserAgent).Name,
            "is_bot" => e => BotDetector.ClassifyCached(e.UserAgent).IsBot ? "true" : "false",
            "is_threat" => e => ThreatDetector.Detect(e).IsThreat ? "true" : "false",
            "threat_category" => e => ThreatDetector.Detect(e).Category,
            "threat_severity" => e => ThreatDetector.Detect(e).Severity,
            "server_ip" => e => e.ServerIp,
            "username" => e => e.Username,
            "user_agent" => e => e.UserAgent,
            "referer" => e => e.Referer,
            "host" => e => e.Host,
            "port" => e => e.Port?.ToString(CultureInfo.InvariantCulture) ?? "",
            "time_taken" => e => e.TimeTakenMs?.ToString(CultureInfo.InvariantCulture) ?? "",
            "bytes_sent" => e => e.BytesSent?.ToString(CultureInfo.InvariantCulture) ?? "",
            "bytes_received" => e => e.BytesReceived?.ToString(CultureInfo.InvariantCulture) ?? "",
            "substatus" => e => e.SubStatus?.ToString(CultureInfo.InvariantCulture) ?? "",
            "win32_status" => e => e.Win32Status?.ToString(CultureInfo.InvariantCulture) ?? "",
            "protocol" => e => e.Protocol,
            _ => e => e.Extra != null && e.Extra.TryGetValue(field, out var v) ? v : "",
        };
    }

    private static string DecodeStem(string s) => PercentDecode(s, plusAsSpace: false);

    private static string DecodeQuery(string s) => PercentDecode(s, plusAsSpace: true);

    /// <summary>解码 %XX 序列；UTF-8 与 GBK（GB18030）编码的中文 URL 都能正确还原。</summary>
    private static string PercentDecode(string s, bool plusAsSpace)
    {
        if (string.IsNullOrEmpty(s)) return s;
        if (!s.Contains('%') && !(plusAsSpace && s.Contains('+'))) return s;
        try
        {
            var bytes = new List<byte>(s.Length);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '%' && i + 2 < s.Length && TryHex(s[i + 1], out var h1) && TryHex(s[i + 2], out var h2))
                {
                    bytes.Add((byte)((h1 << 4) | h2));
                    i += 2;
                }
                else if (plusAsSpace && c == '+')
                {
                    bytes.Add((byte)' ');
                }
                else if (c < 128)
                {
                    bytes.Add((byte)c);
                }
                else
                {
                    bytes.AddRange(Encoding.UTF8.GetBytes(c.ToString()));
                }
            }
            return Logs.LineDecoder.Decode(bytes.ToArray(), 0, bytes.Count);
        }
        catch
        {
            return s;
        }
    }

    private static bool TryHex(char c, out int value)
    {
        if (c >= '0' && c <= '9') { value = c - '0'; return true; }
        if (c >= 'a' && c <= 'f') { value = c - 'a' + 10; return true; }
        if (c >= 'A' && c <= 'F') { value = c - 'A' + 10; return true; }
        value = 0;
        return false;
    }

    private static string BuildUrl(string stem, string query) => string.IsNullOrEmpty(query) ? stem : stem + "?" + query;

    private static bool MatchesSearch(LogEntry e, string s, IpGeoService? geo = null)
    {
        static bool C(string? v, string s) => !string.IsNullOrEmpty(v) && v.Contains(s, StringComparison.OrdinalIgnoreCase);
        if (C(e.UriStem, s) || C(e.UriQuery, s) || C(e.ClientIp, s) || C(e.UserAgent, s) ||
            C(e.Referer, s) || C(e.Method, s) || C(e.Username, s) || C(e.Host, s) ||
            C(e.ServerIp, s) || C(e.Status?.ToString(CultureInfo.InvariantCulture), s) || C(e.Site, s))
            return true;
        var bot = BotDetector.ClassifyCached(e.UserAgent);
        if (C(bot.Name, s) || C(bot.Label, s)) return true;
        var threat = ThreatDetector.Detect(e);
        if (threat.IsThreat && (C(threat.Category, s) || C(threat.Label, s) || C(threat.Severity, s) || C(threat.Reason, s))) return true;
        if (geo != null && C(geo.GetLocation(e.ClientIp), s)) return true;
        if (e.Extra != null)
        {
            foreach (var kv in e.Extra)
                if (C(kv.Value, s)) return true;
        }
        return false;
    }

    private static string Describe(FilterGroup? g, string? search)
    {
        var parts = new List<string>();
        if (!string.IsNullOrWhiteSpace(search)) parts.Add($"搜索:{search}");
        if (g != null)
        {
            var conds = g.Conditions.Select(c => $"{c.Field} {c.Op} {c.Value}").ToList();
            if (conds.Count > 0) parts.Add($"({string.Join(g.Logic == "or" ? " OR " : " AND ", conds)})");
        }
        return string.Join(" ", parts);
    }
}
