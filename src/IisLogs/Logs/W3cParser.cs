using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace IisLogs.Logs;

/// <summary>按 #Fields 编译出的字段索引表。</summary>
public sealed class FieldMap
{
    public string[] Fields { get; }
    public int Date = -1, Time = -1, ServerIp = -1, Method = -1, UriStem = -1, UriQuery = -1;
    public int Port = -1, Username = -1, ClientIp = -1, UserAgent = -1, Referer = -1;
    public int Status = -1, SubStatus = -1, Win32Status = -1, TimeTaken = -1;
    public int BytesSent = -1, BytesReceived = -1, Host = -1, Protocol = -1;
    public List<(int Index, string Name)> Extras { get; } = new();

    public FieldMap(string[] fields)
    {
        Fields = fields;
        for (int i = 0; i < fields.Length; i++)
        {
            switch (fields[i].ToLowerInvariant())
            {
                case "date": Date = i; break;
                case "time": Time = i; break;
                case "s-ip": ServerIp = i; break;
                case "cs-method": Method = i; break;
                case "cs-uri-stem": UriStem = i; break;
                case "cs-uri-query": UriQuery = i; break;
                case "s-port": Port = i; break;
                case "cs-username": Username = i; break;
                case "c-ip": ClientIp = i; break;
                case "cs(user-agent)": UserAgent = i; break;
                case "cs(referer)": Referer = i; break;
                case "sc-status": Status = i; break;
                case "sc-substatus": SubStatus = i; break;
                case "sc-win32-status": Win32Status = i; break;
                case "time-taken": TimeTaken = i; break;
                case "sc-bytes": BytesSent = i; break;
                case "cs-bytes": BytesReceived = i; break;
                case "cs-host": Host = i; break;
                case "cs-version": Protocol = i; break;
                default:
                    Extras.Add((i, fields[i]));
                    break;
            }
        }
    }
}

public sealed class ParseResult
{
    public LogEntry? Entry { get; init; }
    public bool Malformed { get; init; }
    public bool IsHeader { get; init; }
    public string[]? NewFields { get; init; }
}

public static class W3cParser
{
    private static readonly Regex FileDateRegex = new(@"(?:^|[\\/])(?:u_ex|u_in|ex|in)(\d{6})(?:\.log)?$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static string[] ParseFieldsLine(string line)
    {
        var idx = line.IndexOf(':');
        if (idx < 0) return Array.Empty<string>();
        return line[(idx + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    public static LogFileMeta ParseHeader(string filePath, int maxBytes = 262144)
    {
        var meta = new LogFileMeta();
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buf = new byte[Math.Min(maxBytes, (int)Math.Min(int.MaxValue, Math.Max(1024, fs.Length)))];
            int total = 0;
            while (total < buf.Length)
            {
                int n = fs.Read(buf, total, buf.Length - total);
                if (n <= 0) break;
                total += n;
            }
            meta = ParseHeaderBuffer(buf.AsSpan(0, total), filePath);
        }
        catch
        {
            // 文件被占用或不可读时返回空字段，查询时会再次尝试
        }
        return meta;
    }

    public static LogFileMeta ParseHeaderBuffer(ReadOnlySpan<byte> data, string filePath)
    {
        var meta = new LogFileMeta();
        int pos = 0;
        int lineNo = 0;
        string[]? fields = null;
        long headerEnd = 0;
        int headerLines = 0;
        bool first = true;

        while (pos < data.Length)
        {
            int nl = data[pos..].IndexOf((byte)'\n');
            int end = nl < 0 ? data.Length : pos + nl;
            var lineBytes = data[pos..end];
            if (lineBytes.Length > 0 && lineBytes[^1] == (byte)'\r') lineBytes = lineBytes[..^1];
            var line = LineDecoder.Decode(lineBytes);
            if (first)
            {
                if (line.Length > 0 && line[0] == '\uFEFF') line = line[1..];
                first = false;
            }
            lineNo++;
            if (line.StartsWith('#'))
            {
                if (line.StartsWith("#Fields:", StringComparison.OrdinalIgnoreCase))
                {
                    fields = ParseFieldsLine(line);
                    headerLines = lineNo;
                    headerEnd = nl < 0 ? data.Length : pos + nl + 1;
                }
                else if (line.StartsWith("#Date:", StringComparison.OrdinalIgnoreCase))
                {
                    var d = line[6..].Trim();
                    if (DateTime.TryParse(d, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dt))
                        meta.FileDate = dt.ToString("yyyy-MM-dd");
                }
                pos = nl < 0 ? data.Length : pos + nl + 1;
                continue;
            }
            // 第一条数据行
            headerEnd = pos;
            break;
        }

        if (fields != null)
        {
            meta.Fields = fields;
            meta.HeaderEndOffset = headerEnd;
            meta.HeaderLineCount = headerLines;
            meta.DateFieldIndex = Array.FindIndex(fields, f => f.Equals("date", StringComparison.OrdinalIgnoreCase));
            meta.TimeFieldIndex = Array.FindIndex(fields, f => f.Equals("time", StringComparison.OrdinalIgnoreCase));
        }

        if (string.IsNullOrEmpty(meta.FileDate))
        {
            var m = FileDateRegex.Match(filePath);
            if (m.Success && DateTime.TryParseExact(m.Groups[1].Value, "yyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var fd))
                meta.FileDate = fd.ToString("yyyy-MM-dd");
        }
        return meta;
    }

    public static DateOnly? DateFromFileName(string fileName)
    {
        var m = FileDateRegex.Match(fileName);
        if (m.Success && DateTime.TryParseExact(m.Groups[1].Value, "yyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var d))
            return DateOnly.FromDateTime(d);
        return null;
    }

    /// <summary>解析一行；header 行返回 IsHeader。</summary>
    public static ParseResult ParseLine(string line, FieldMap map, string site, DateOnly fallbackDate)
    {
        if (line.Length == 0) return new ParseResult { Entry = null };
        if (line[0] == '#')
        {
            if (line.StartsWith("#Fields:", StringComparison.OrdinalIgnoreCase))
                return new ParseResult { IsHeader = true, NewFields = ParseFieldsLine(line) };
            return new ParseResult { IsHeader = true };
        }

        var count = map.Fields.Length;
        if (count == 0) return new ParseResult { Malformed = true };

        // 按空格切分，支持双引号包裹；字段数不匹配视为坏行
        var tokens = new string[count];
        int ti = 0;
        int i = 0;
        int len = line.Length;
        while (i < len)
        {
            while (i < len && line[i] == ' ') i++;
            if (i >= len) break;
            if (ti >= count) return new ParseResult { Malformed = true };

            if (line[i] == '"')
            {
                i++;
                var sb = new StringBuilder();
                while (i < len)
                {
                    if (line[i] == '"')
                    {
                        if (i + 1 < len && line[i + 1] == '"') { sb.Append('"'); i += 2; continue; }
                        i++;
                        break;
                    }
                    sb.Append(line[i++]);
                }
                tokens[ti++] = sb.ToString();
                while (i < len && line[i] != ' ') i++;
            }
            else
            {
                int start = i;
                while (i < len && line[i] != ' ') i++;
                tokens[ti++] = line[start..i];
            }
        }
        if (ti != count) return new ParseResult { Malformed = true };

        // 时间
        int year, month, day, hour = 0, minute = 0, second = 0;
        if (map.Date >= 0 && TryParseDate(tokens[map.Date], out year, out month, out day))
        {
            if (map.Time >= 0) TryParseTime(tokens[map.Time], out hour, out minute, out second);
        }
        else
        {
            year = fallbackDate.Year; month = fallbackDate.Month; day = fallbackDate.Day;
            if (map.Time >= 0) TryParseTime(tokens[map.Time], out hour, out minute, out second);
        }
        DateTime ts;
        try
        {
            ts = new DateTime(year, month, day, hour, minute, second, DateTimeKind.Utc);
        }
        catch
        {
            return new ParseResult { Malformed = true };
        }

        var e = new LogEntry
        {
            Timestamp = ts,
            Site = site,
            ServerIp = Get(tokens, map.ServerIp),
            Method = Get(tokens, map.Method),
            UriStem = Get(tokens, map.UriStem),
            UriQuery = Get(tokens, map.UriQuery),
            Port = GetInt(tokens, map.Port),
            Username = Get(tokens, map.Username),
            ClientIp = Get(tokens, map.ClientIp),
            UserAgent = Get(tokens, map.UserAgent),
            Referer = Get(tokens, map.Referer),
            Status = GetInt(tokens, map.Status),
            SubStatus = GetInt(tokens, map.SubStatus),
            Win32Status = GetLong(tokens, map.Win32Status),
            TimeTakenMs = GetLong(tokens, map.TimeTaken),
            BytesSent = GetLong(tokens, map.BytesSent),
            BytesReceived = GetLong(tokens, map.BytesReceived),
            Host = Get(tokens, map.Host),
            Protocol = Get(tokens, map.Protocol),
        };

        if (map.Extras.Count > 0)
        {
            var extra = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (idx, name) in map.Extras)
            {
                var v = tokens[idx];
                if (v != "-") extra[name] = v;
            }
            if (extra.Count > 0) e.Extra = extra;
        }
        return new ParseResult { Entry = e };
    }

    private static string Get(string[] tokens, int idx) => idx < 0 ? "" : (tokens[idx] == "-" ? "" : tokens[idx]);

    private static int? GetInt(string[] tokens, int idx)
    {
        if (idx < 0) return null;
        var s = tokens[idx];
        if (s == "-" || s.Length == 0) return null;
        return int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : null;
    }

    private static long? GetLong(string[] tokens, int idx)
    {
        if (idx < 0) return null;
        var s = tokens[idx];
        if (s == "-" || s.Length == 0) return null;
        return long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : null;
    }

    public static bool TryParseDate(ReadOnlySpan<char> s, out int y, out int m, out int d)
    {
        y = m = d = 0;
        if (s.Length < 10 || s[4] != '-' || s[7] != '-') return false;
        if (!TryDigits(s, 0, 4, out y) || !TryDigits(s, 5, 2, out m) || !TryDigits(s, 8, 2, out d)) return false;
        return m is >= 1 and <= 12 && d is >= 1 and <= 31;
    }

    public static bool TryParseTime(ReadOnlySpan<char> s, out int h, out int mi, out int sec)
    {
        h = mi = sec = 0;
        if (s.Length < 8 || s[2] != ':' || s[5] != ':') return false;
        if (!TryDigits(s, 0, 2, out h) || !TryDigits(s, 3, 2, out mi) || !TryDigits(s, 6, 2, out sec)) return false;
        return h is >= 0 and <= 23 && mi is >= 0 and <= 59 && sec is >= 0 and <= 59;
    }

    private static bool TryDigits(ReadOnlySpan<char> s, int start, int len, out int value)
    {
        value = 0;
        for (int i = start; i < start + len; i++)
        {
            char c = s[i];
            if (c < '0' || c > '9') return false;
            value = value * 10 + (c - '0');
        }
        return true;
    }
}
