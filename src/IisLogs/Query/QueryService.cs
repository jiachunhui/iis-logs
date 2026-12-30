using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.CompilerServices;
using IisLogs.Config;
using IisLogs.Geo;
using IisLogs.Logs;

namespace IisLogs.Query;

public sealed class QueryRequest
{
    public string? Site { get; set; }
    public string? From { get; set; }
    public string? To { get; set; }
    public string? Search { get; set; }
    public FilterGroup? Filter { get; set; }
    public bool DecodeUrl { get; set; }
    public string? Sort { get; set; } = "desc";
    public int Limit { get; set; } = 100;
    public string? Cursor { get; set; }
}

public sealed class QueryCursor
{
    public string File { get; set; } = "";
    public long Offset { get; set; }
    public string Direction { get; set; } = "desc";
}

public sealed class LogRow
{
    public string Timestamp { get; set; } = "";
    public string Site { get; set; } = "";
    public string Method { get; set; } = "";
    public string Url { get; set; } = "";
    public string UriStem { get; set; } = "";
    public string UriQuery { get; set; } = "";
    public int? Status { get; set; }
    public int? SubStatus { get; set; }
    public long? Win32Status { get; set; }
    public long? TimeTakenMs { get; set; }
    public long? BytesSent { get; set; }
    public long? BytesReceived { get; set; }
    public string ClientIp { get; set; } = "";
    public string ServerIp { get; set; } = "";
    public int? Port { get; set; }
    public string Username { get; set; } = "";
    public string UserAgent { get; set; } = "";
    public string Referer { get; set; } = "";
    public string Host { get; set; } = "";
    public string Protocol { get; set; } = "";
    public Dictionary<string, string>? Extra { get; set; }
    public string ClientLocation { get; set; } = "";
    public string BotCategory { get; set; } = "";
    public string BotLabel { get; set; } = "";
    public string BotName { get; set; } = "";
    public bool IsBot { get; set; }
    public bool IsThreat { get; set; }
    public string ThreatCategory { get; set; } = "";
    public string ThreatLabel { get; set; } = "";
    public string ThreatSeverity { get; set; } = "";
    public string ThreatReason { get; set; } = "";

    [System.Text.Json.Serialization.JsonIgnore] public string File { get; set; } = "";
    [System.Text.Json.Serialization.JsonIgnore] public long Offset { get; set; }

    public static LogRow From(LogEntry e, string tzId, IpGeoService? geo = null)
    {
        var bot = BotDetector.ClassifyCached(e.UserAgent);
        var threat = ThreatDetector.Detect(e);
        return new LogRow
        {
            Timestamp = TimeZones.ToLocalString(e.Timestamp, tzId),
            Site = e.Site,
            Method = e.Method,
            Url = e.Url,
            UriStem = e.UriStem,
            UriQuery = e.UriQuery,
            Status = e.Status,
            SubStatus = e.SubStatus,
            Win32Status = e.Win32Status,
            TimeTakenMs = e.TimeTakenMs,
            BytesSent = e.BytesSent,
            BytesReceived = e.BytesReceived,
            ClientIp = e.ClientIp,
            ClientLocation = geo?.GetLocation(e.ClientIp) ?? "",
            BotCategory = bot.Category,
            BotLabel = bot.Label,
            BotName = bot.Name,
            IsBot = bot.IsBot,
            IsThreat = threat.IsThreat,
            ThreatCategory = threat.Category,
            ThreatLabel = threat.Label,
            ThreatSeverity = threat.Severity,
            ThreatReason = threat.Reason,
            ServerIp = e.ServerIp,
            Port = e.Port,
            Username = e.Username,
            UserAgent = e.UserAgent,
            Referer = e.Referer,
            Host = e.Host,
            Protocol = e.Protocol,
            Extra = e.Extra,
            File = e.FilePath,
            Offset = e.LineEndOffset,
        };
    }
}

public static class TimeZones
{
    public static TimeZoneInfo Resolve(string? tz)
    {
        if (string.IsNullOrWhiteSpace(tz) || tz.Equals("Local", StringComparison.OrdinalIgnoreCase)) return TimeZoneInfo.Local;
        try { return TimeZoneInfo.FindSystemTimeZoneById(tz); } catch { return TimeZoneInfo.Local; }
    }

    public static string ToLocalString(DateTime utc, string tzId)
    {
        var local = TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), Resolve(tzId));
        return local.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    }
}

public sealed class CountItem
{
    public string Key { get; set; } = "";
    public long Count { get; set; }
}

public sealed class TimelinePoint
{
    public string Time { get; set; } = "";
    public long Count { get; set; }
    public long Errors { get; set; }
    public long Threat { get; set; }
}

public sealed class AggregateResult
{
    public long Total { get; set; }
    public long ScannedLines { get; set; }
    public long MalformedLines { get; set; }
    public long ScannedFiles { get; set; }
    public bool ScanComplete { get; set; }
    public long Status2xx { get; set; }
    public long Status3xx { get; set; }
    public long Status4xx { get; set; }
    public long Status5xx { get; set; }
    public long StatusOther { get; set; }
    public long? TimeMinMs { get; set; }
    public long? TimeMaxMs { get; set; }
    public long? TimeP50Ms { get; set; }
    public long? TimeP95Ms { get; set; }
    public long? TimeP99Ms { get; set; }
    public long? TimeAvgMs { get; set; }
    public List<CountItem> TopUrls { get; set; } = new();
    public List<CountItem> TopClientIps { get; set; } = new();
    public List<CountItem> TopUserAgents { get; set; } = new();
    public List<IpStat> TopIps { get; set; } = new();
    public List<CountItem> BotCategoryCounts { get; set; } = new();
    public List<BotStat> BotStats { get; set; } = new();
    public long BotRequests { get; set; }
    public long BrowserRequests { get; set; }
    public long OtherRequests { get; set; }
    public long TotalBytesSent { get; set; }
    public int UniqueIps { get; set; }
    public int UniqueUrls { get; set; }
    public List<SiteStat> SiteStats { get; set; } = new();
    public List<UrlStat> SlowUrls { get; set; } = new();
    public List<UrlStat> ErrorUrls { get; set; } = new();
    public List<CountItem> MethodCounts { get; set; } = new();
    public List<HourStat> HourCounts { get; set; } = new();
    public List<IpStat> NotFoundIps { get; set; } = new();
    public long ThreatCount { get; set; }
    public List<CountItem> ThreatCategories { get; set; } = new();
    public List<IpStat> TopThreatIps { get; set; } = new();
    public List<ThreatUrlStat> ThreatSuccessUrls { get; set; } = new();
    public long Threat2xx { get; set; }
    public long Threat3xx { get; set; }
    public long Threat4xx { get; set; }
    public long Threat5xx { get; set; }
    public long ThreatOther { get; set; }
    public List<CountItem> StatusCounts { get; set; } = new();
    public List<TimelinePoint> Timeline { get; set; } = new();
    public string DataMinTime { get; set; } = "";
    public string DataMaxTime { get; set; } = "";
    public long ElapsedMs { get; set; }
    public List<string> Warnings { get; set; } = new();
    public long IndexHitFiles { get; set; }
    public long IndexMissFiles { get; set; }
}

public sealed class SiteStat
{
    public string Site { get; set; } = "";
    public long Count { get; set; }
    public long Errors4xx { get; set; }
    public long Errors5xx { get; set; }
    public long BytesSent { get; set; }
    public long AvgMs { get; set; }
    public int UniqueIps { get; set; }
}

public sealed class UrlStat
{
    public string Url { get; set; } = "";
    public long Count { get; set; }
    public long Errors { get; set; }
    public long AvgMs { get; set; }
    public long MaxMs { get; set; }
    public long SlowCount { get; set; }
    public long BytesSent { get; set; }
}

public sealed class HourStat
{
    public int Hour { get; set; }
    public long Count { get; set; }
    public long Errors { get; set; }
}

public sealed class IpStat
{
    public string Ip { get; set; } = "";
    public long Count { get; set; }
    public long Errors { get; set; }
    public string Location { get; set; } = "";
    public string BotCategory { get; set; } = "";
    public string BotLabel { get; set; } = "";
    public string BotName { get; set; } = "";
    public string UserAgent { get; set; } = "";
    public bool IsBot { get; set; }
    public long ThreatCount { get; set; }
    public string ThreatCategory { get; set; } = "";
    public string ThreatLabel { get; set; } = "";
    public string LastTime { get; set; } = "";
}

public sealed class ThreatUrlStat
{
    public string Url { get; set; } = "";
    public long Count { get; set; }
    public int Status { get; set; }
    public string Category { get; set; } = "";
    public string Label { get; set; } = "";
}

public sealed class BotStat
{
    public string Category { get; set; } = "";
    public string Label { get; set; } = "";
    public string Name { get; set; } = "";
    public long Count { get; set; }
    public long Errors { get; set; }
    public int UniqueIps { get; set; }
    public string SampleUa { get; set; } = "";
}

public sealed class QueryResponse
{
    public List<LogRow> Rows { get; set; } = new();
    public string? NextCursor { get; set; }
    public bool HasMore { get; set; }
    public AggregateResult? Aggregate { get; set; }
    public long ElapsedMs { get; set; }
    public long ScannedFiles { get; set; }
    public long ScannedLines { get; set; }
    public long MalformedLines { get; set; }
    public bool Truncated { get; set; }
    public bool ScanComplete { get; set; }
    public List<string> Warnings { get; set; } = new();
    public string TimeZone { get; set; } = "";
}

public sealed class QueryService
{
    private readonly CatalogService _catalog;
    private readonly Func<AppConfig> _config;
    private readonly IpGeoService? _geo;
    private readonly FileStatsIndex? _index;

    public QueryService(CatalogService catalog, Func<AppConfig> config, IpGeoService? geo = null, FileStatsIndex? index = null)
    {
        _catalog = catalog;
        _config = config;
        _geo = geo;
        _index = index;
    }

    private sealed class Prepared
    {
        public List<LogFileInfo> Files = new();
        public CompiledFilter Filter = null!;
        public QueryCursor? Cursor;
        public bool Desc;
        public List<string> Warnings = new();
        public string TzId = "Local";
        public int MaxLineLength = 65536;
        public int TimeoutSeconds = 120;
        public DateTime? FromUtc;
        public DateTime? ToUtc;
    }

    private Prepared Prepare(QueryRequest req, bool useCursor)
    {
        var cfg = _config();
        var snap = _catalog.GetSnapshot();
        var desc = !string.Equals(req.Sort, "asc", StringComparison.OrdinalIgnoreCase);
        var warnings = new List<string>();
        var (from, to) = ParseRange(req.From, req.To, cfg.TimeZone);

        var selected = snap.Files.AsEnumerable();
        if (!string.IsNullOrWhiteSpace(req.Site) && req.Site != "all")
        {
            var site = req.Site;
            selected = selected.Where(f => string.Equals(f.SiteId, site, StringComparison.OrdinalIgnoreCase)
                                        || string.Equals(f.SiteName, site, StringComparison.OrdinalIgnoreCase));
        }
        var list = selected.ToList();
        if (from.HasValue)
        {
            var d = DateOnly.FromDateTime(from.Value.UtcDateTime);
            list = list.Where(f => f.Date >= d.AddDays(-1)).ToList();
        }
        if (to.HasValue)
        {
            var d = DateOnly.FromDateTime(to.Value.UtcDateTime);
            list = list.Where(f => f.Date <= d.AddDays(1)).ToList();
        }

        list = desc
            ? list.OrderByDescending(f => f.Date).ThenByDescending(f => f.Name, StringComparer.OrdinalIgnoreCase).ToList()
            : list.OrderBy(f => f.Date).ThenBy(f => f.Name, StringComparer.OrdinalIgnoreCase).ToList();

        QueryCursor? cursor = null;
        if (useCursor && !string.IsNullOrEmpty(req.Cursor) && TryDecodeCursor(req.Cursor, out var c))
        {
            cursor = c;
            var idx = list.FindIndex(f => string.Equals(f.Path, c.File, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
                throw new QueryException("查询游标已失效（日志文件可能已轮转），请重新查询");
            list = list.Skip(idx).ToList();
        }

        var maxFiles = Math.Max(1, cfg.Query.MaxScanFiles);
        if (list.Count > maxFiles)
        {
            var total = list.Count;
            list = desc ? list.Take(maxFiles).ToList() : list.TakeLast(maxFiles).ToList();
            warnings.Add($"匹配到 {total} 个日志文件，已限制扫描最近 {maxFiles} 个，请缩小时间范围");
        }

        var compiled = FilterCompiler.Compile(req.Filter, req.Search, req.DecodeUrl, from, to, _geo);
        return new Prepared
        {
            Files = list,
            Filter = compiled,
            Cursor = cursor,
            Desc = desc,
            Warnings = warnings,
            TzId = cfg.TimeZone,
            MaxLineLength = cfg.Query.MaxLineLength,
            TimeoutSeconds = cfg.Query.TimeoutSeconds,
            FromUtc = from?.UtcDateTime,
            ToUtc = to?.UtcDateTime,
        };
    }

    /// <summary>读取文件第一条数据记录的时间戳（用于按时间跳过整个文件）。</summary>
    private static DateTime? ReadFirstDataTimestamp(LogFileInfo file, FieldMap map, DateOnly fallback)
    {
        try
        {
            foreach (var line in LineReaders.ReadForward(file.Path, Math.Min(file.HeaderEndOffset, file.Size), 8192, CancellationToken.None))
            {
                if (line.Text.Length == 0 || line.Text[0] == '#') continue;
                var pr = W3cParser.ParseLine(line.Text, map, file.SiteName, fallback);
                return pr.Entry?.Timestamp;
            }
        }
        catch { }
        return null;
    }

    private static DateTime? ReadLastDataTimestamp(LogFileInfo file, FieldMap map, DateOnly fallback)
    {
        try
        {
            foreach (var line in LineReaders.ReadReverse(file.Path, null, 8192, CancellationToken.None))
            {
                if (line.Text.Length == 0 || line.Text[0] == '#') continue;
                var pr = W3cParser.ParseLine(line.Text, map, file.SiteName, fallback);
                return pr.Entry?.Timestamp;
            }
        }
        catch { }
        return null;
    }

    public async Task<QueryResponse> ExecuteAsync(QueryRequest req, CancellationToken ct)
    {
        return await Task.Run(() => ExecuteCore(req, ct), ct);
    }

    private QueryResponse ExecuteCore(QueryRequest req, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var p = Prepare(req, useCursor: true);
        var limit = Math.Clamp(req.Limit <= 0 ? 100 : req.Limit, 1, 1000);
        var rows = new List<LogRow>(limit);
        var state = new ScanState { Complete = true };
        var warnings = new ConcurrentBag<string>();
        var deadline = DateTime.UtcNow.AddSeconds(p.TimeoutSeconds);
        LogEntry? last = null;

        try
        {
            if (p.Desc)
                Scan(p, limit, rows, state, warnings, deadline, ct, e => last = e, reverse: true);
            else
                Scan(p, limit, rows, state, warnings, deadline, ct, e => last = e, reverse: false);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            warnings.Add("扫描出错：" + ex.Message);
            state.Complete = false;
        }

        string? nextCursor = null;
        bool hasMore = false;
        if (last != null && rows.Count >= limit)
        {
            var offset = p.Desc ? last.LineStartOffset : last.LineEndOffset;
            nextCursor = EncodeCursor(last.FilePath, offset, p.Desc ? "desc" : "asc");
            hasMore = true;
        }

        var allWarnings = p.Warnings.Concat(warnings.Distinct()).ToList();
        if (!state.Complete && !allWarnings.Any(w => w.Contains("扫描出错") || w.Contains("扫描超时")))
            allWarnings.Add("扫描超时，结果不完整，请缩小时间范围或增加查询超时");
        if (state.Malformed > 0)
            allWarnings.Add($"有 {state.Malformed:N0} 行日志格式无法解析（字段数与 #Fields 不匹配），已跳过");
        if (rows.Count == 0 && state.Lines > 0 && state.MinTicks != long.MaxValue)
        {
            var dataMin = TimeZones.ToLocalString(new DateTime(state.MinTicks, DateTimeKind.Utc), p.TzId);
            var dataMax = TimeZones.ToLocalString(new DateTime(state.MaxTicks, DateTimeKind.Utc), p.TzId);
            allWarnings.Add($"扫描了 {state.Lines:N0} 行，但没有记录命中当前条件；日志实际时间范围为 {dataMin} ~ {dataMax}（{p.TzId}）");
        }

        sw.Stop();
        return new QueryResponse
        {
            Rows = rows,
            NextCursor = nextCursor,
            HasMore = hasMore,
            ElapsedMs = sw.ElapsedMilliseconds,
            ScannedFiles = state.Files,
            ScannedLines = state.Lines,
            MalformedLines = state.Malformed,
            Truncated = state.Truncated,
            ScanComplete = state.Complete,
            Warnings = allWarnings.Distinct().ToList(),
            TimeZone = p.TzId,
        };
    }

    private void Scan(Prepared p, int limit, List<LogRow> rows, ScanState state, ConcurrentBag<string> warnings,
        DateTime deadline, CancellationToken ct, Action<LogEntry> onMatch, bool reverse)
    {
        foreach (var file in p.Files)
        {
            ct.ThrowIfCancellationRequested();
            if (DateTime.UtcNow > deadline) { state.Complete = false; return; }

            long? endOffset = null;
            long startOffset = 0;
            if (p.Cursor != null && string.Equals(file.Path, p.Cursor.File, StringComparison.OrdinalIgnoreCase))
            {
                if (reverse)
                {
                    if (p.Cursor.Offset <= 0) continue;
                    endOffset = p.Cursor.Offset;
                }
                else startOffset = p.Cursor.Offset;
            }

            Interlocked.Increment(ref state.Files);
            var map = new FieldMap(file.Fields);
            var fallback = file.Date;
            IEnumerable<LogLine> lines = reverse
                ? LineReaders.ReadReverse(file.Path, endOffset, p.MaxLineLength, ct)
                : LineReaders.ReadForward(file.Path, startOffset, p.MaxLineLength, ct);

            try
            {
                foreach (var line in lines)
                {
                    ct.ThrowIfCancellationRequested();
                    if ((Interlocked.Increment(ref state.Lines) & 0x3FF) == 0 && DateTime.UtcNow > deadline) { state.Complete = false; return; }
                    if (line.Oversized) { Interlocked.Increment(ref state.Malformed); continue; }

                    var pr = W3cParser.ParseLine(line.Text, map, file.SiteName, fallback);
                    if (pr.IsHeader)
                    {
                        if (!reverse && pr.NewFields is { Length: > 0 }) map = new FieldMap(pr.NewFields);
                        continue;
                    }
                    if (pr.Entry == null)
                    {
                        if (pr.Malformed) Interlocked.Increment(ref state.Malformed);
                        continue;
                    }
                    var e = pr.Entry;
                    e.FilePath = file.Path;
                    e.LineStartOffset = line.StartOffset;
                    e.LineEndOffset = line.EndOffset;
                    state.Observe(e.Timestamp);
                    if (!p.Filter.Matches(e)) continue;
                    rows.Add(LogRow.From(e, p.TzId, _geo));
                    onMatch(e);
                    if (rows.Count >= limit) return;
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                warnings.Add($"读取 {file.Name} 失败：{ex.Message}");
                state.Complete = false;
            }
        }
    }

    private sealed class FileChunk
    {
        public LogFileInfo File = null!;
        public long Start;
        public long End;
        public bool TrackFile;
    }

    private sealed class FileScanAccumulator
    {
        public AggregateAccumulator Acc = null!;
        public long Lines;
        public long Malformed;
        public long MinTicks = long.MaxValue;
        public long MaxTicks = long.MinValue;
        public bool Failed;
    }

    private sealed class ChunkScanResult
    {
        public AggregateAccumulator Acc = null!;
        public long Lines;
        public long Malformed;
        public long MinTicks = long.MaxValue;
        public long MaxTicks = long.MinValue;
        public bool Failed;
    }

    private static bool IsPlainTimeRange(QueryRequest req)
    {
        if (!string.IsNullOrWhiteSpace(req.Search)) return false;
        return !HasFilterConditions(req.Filter);
    }

    private static bool HasFilterConditions(FilterGroup? g)
    {
        if (g == null) return false;
        if (g.Conditions != null && g.Conditions.Any(c => c != null && !string.IsNullOrWhiteSpace(c.Field))) return true;
        return g.Groups != null && g.Groups.Any(HasFilterConditions);
    }

    private static bool SnapshotCoversRange(FileStatsSnapshot snap, DateTime? fromUtc, DateTime? toUtc)
    {
        if (snap.Lines == 0 || snap.MinTicks == long.MaxValue || snap.MaxTicks == long.MinValue) return true;
        if (fromUtc.HasValue && snap.MinTicks < fromUtc.Value.Ticks) return false;
        if (toUtc.HasValue && snap.MaxTicks > toUtc.Value.Ticks) return false;
        return true;
    }

    /// <summary>把大文件按换行边界切成多块，便于多核并行统计。</summary>
    private static List<FileChunk> SplitFile(LogFileInfo file, long start, long end, int maxChunks)
    {
        var result = new List<FileChunk>();
        long size = end - start;
        if (size <= 0) return result;
        int parts = Math.Clamp((int)(size / (8L * 1024 * 1024)), 1, Math.Max(1, maxChunks));
        if (parts <= 1)
        {
            result.Add(new FileChunk { File = file, Start = start, End = end });
            return result;
        }
        try
        {
            using var fs = new FileStream(file.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            long len = fs.Length;
            if (len < end) { end = len; size = end - start; }
            if (size <= 0) return result;
            var boundaries = new List<long> { start };
            var buf = new byte[64 * 1024];
            for (int i = 1; i < parts; i++)
            {
                long target = start + size * i / parts;
                if (target <= boundaries[^1]) continue;
                fs.Seek(target, SeekOrigin.Begin);
                long pos = target;
                long boundary = -1;
                while (pos < end)
                {
                    int n = fs.Read(buf, 0, (int)Math.Min(buf.Length, end - pos));
                    if (n <= 0) break;
                    int idx = Array.IndexOf(buf, (byte)'\n', 0, n);
                    if (idx >= 0) { boundary = pos + idx + 1; break; }
                    pos += n;
                }
                if (boundary > boundaries[^1] && boundary < end) boundaries.Add(boundary);
            }
            boundaries.Add(end);
            for (int i = 0; i < boundaries.Count - 1; i++)
                result.Add(new FileChunk { File = file, Start = boundaries[i], End = boundaries[i + 1] });
            return result;
        }
        catch
        {
            result.Clear();
            result.Add(new FileChunk { File = file, Start = start, End = end });
            return result;
        }
    }

    public async Task<AggregateResult> AggregateAsync(QueryRequest req, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var p = Prepare(req, useCursor: false);
        var final = new AggregateAccumulator(p.TzId);
        var warnings = new ConcurrentBag<string>();
        var state = new ScanState { Complete = true };
        var complete = true;
        var concurrency = Math.Max(1, _config().Query.ScanConcurrency);
        var useIndex = _index != null && IsPlainTimeRange(req);
        long hits = 0, misses = 0;

        // 构建并行扫描块：大文件按换行切块，多个小文件则直接并行
        var chunks = new List<FileChunk>();
        var fileAccs = new ConcurrentDictionary<string, FileScanAccumulator>(StringComparer.OrdinalIgnoreCase);
        var trackedFiles = new Dictionary<string, LogFileInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var file in p.Files)
        {
            if (file.Size <= 0) continue;

            if (useIndex && !file.IsCurrent)
            {
                var snap = _index!.TryGet(file, p.TzId, p.MaxLineLength, ThreatDetector.Fingerprint);
                if (snap != null && SnapshotCoversRange(snap, p.FromUtc, p.ToUtc))
                {
                    var cached = AggregateAccumulator.FromSnapshot(snap, p.TzId);
                    lock (final) final.MergeFrom(cached);
                    Interlocked.Increment(ref state.Files);
                    Interlocked.Add(ref state.Lines, snap.Lines);
                    Interlocked.Add(ref state.Malformed, snap.Malformed);
                    state.ObserveTicks(snap.MinTicks, snap.MaxTicks);
                    hits++;
                    continue;
                }
                misses++;
            }

            var map = new FieldMap(file.Fields);
            var fallback = file.Date;
            var minTs = p.FromUtc;
            var maxTs = p.ToUtc;
            var covered = true;
            if ((minTs.HasValue || maxTs.HasValue) && !file.IsCurrent && file.Fields.Length > 0)
            {
                var first = ReadFirstDataTimestamp(file, map, fallback);
                if (first.HasValue && maxTs.HasValue && first.Value > maxTs.Value) continue;
                DateTime? last = null;
                if (minTs.HasValue)
                {
                    last = ReadLastDataTimestamp(file, map, fallback);
                    if (last.HasValue && last.Value < minTs.Value) continue;
                }
                covered = (!minTs.HasValue || (first.HasValue && first.Value >= minTs.Value))
                       && (!maxTs.HasValue || (last.HasValue && last.Value <= maxTs.Value));
            }
            else if (minTs.HasValue || maxTs.HasValue)
            {
                covered = false;
            }

            Interlocked.Increment(ref state.Files);
            var track = useIndex && covered && !file.IsCurrent;
            if (track)
            {
                trackedFiles[file.Path] = file;
                fileAccs.TryAdd(file.Path, new FileScanAccumulator { Acc = new AggregateAccumulator(p.TzId) });
            }
            var start = Math.Min(file.HeaderEndOffset, file.Size);
            var fileChunks = SplitFile(file, start, file.Size, concurrency);
            if (track) foreach (var c in fileChunks) c.TrackFile = true;
            chunks.AddRange(fileChunks);
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(p.TimeoutSeconds));

        try
        {
            await Parallel.ForEachAsync(chunks, new ParallelOptions
            {
                MaxDegreeOfParallelism = concurrency,
                CancellationToken = timeoutCts.Token
            }, (chunk, token) =>
            {
                var r = ScanChunkForAggregate(chunk, p, token, warnings);
                Interlocked.Add(ref state.Lines, r.Lines);
                Interlocked.Add(ref state.Malformed, r.Malformed);
                state.ObserveTicks(r.MinTicks, r.MaxTicks);
                if (r.Failed) complete = false;
                if (chunk.TrackFile)
                {
                    var fa = fileAccs[chunk.File.Path];
                    lock (fa)
                    {
                        fa.Acc.MergeFrom(r.Acc);
                        fa.Lines += r.Lines;
                        fa.Malformed += r.Malformed;
                        if (r.MinTicks < fa.MinTicks) fa.MinTicks = r.MinTicks;
                        if (r.MaxTicks > fa.MaxTicks) fa.MaxTicks = r.MaxTicks;
                        if (r.Failed) fa.Failed = true;
                    }
                }
                else
                {
                    lock (final) final.MergeFrom(r.Acc);
                }
                return ValueTask.CompletedTask;
            });
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            complete = false;
        }
        catch (Exception ex)
        {
            warnings.Add("统计出错：" + ex.Message);
            complete = false;
        }

        // 合并按文件累计的结果，并把完整扫描的文件写入统计索引
        foreach (var kv in fileAccs)
        {
            var fa = kv.Value;
            lock (fa)
            {
                lock (final) final.MergeFrom(fa.Acc);
                if (complete && !fa.Failed && fa.Lines > 0 && trackedFiles.TryGetValue(kv.Key, out var file))
                {
                    var snap = fa.Acc.ExportSnapshot();
                    snap.Lines = fa.Lines;
                    snap.Malformed = fa.Malformed;
                    snap.MinTicks = fa.MinTicks;
                    snap.MaxTicks = fa.MaxTicks;
                    snap.Complete = true;
                    _index!.Save(file, p.TzId, p.MaxLineLength, snap, ThreatDetector.Fingerprint);
                }
            }
        }

        state.Complete = complete;
        var res = final.Build(state, warnings, p.TzId, _geo);
        var allWarnings = p.Warnings.Concat(warnings.Distinct()).ToList();
        if (!complete && !allWarnings.Any(w => w.Contains("超时") || w.Contains("出错")))
            allWarnings.Add("统计超时，结果不完整，请缩小时间范围或增加查询超时");
        res.DataMinTime = state.MinTicks == long.MaxValue ? "" : TimeZones.ToLocalString(new DateTime(state.MinTicks, DateTimeKind.Utc), p.TzId);
        res.DataMaxTime = state.MaxTicks == long.MinValue ? "" : TimeZones.ToLocalString(new DateTime(state.MaxTicks, DateTimeKind.Utc), p.TzId);
        if (state.Malformed > 0)
            allWarnings.Add($"有 {state.Malformed:N0} 行日志格式无法解析（字段数与 #Fields 不匹配），已跳过");
        if (res.Total == 0 && state.Lines > 0 && res.DataMinTime.Length > 0)
            allWarnings.Add($"扫描了 {state.Lines:N0} 行，但没有记录落在所选时间范围内；日志实际时间范围为 {res.DataMinTime} ~ {res.DataMaxTime}（{p.TzId}）");
        res.Warnings = allWarnings.Distinct().ToList();
        res.ScanComplete = complete;
        res.ElapsedMs = sw.ElapsedMilliseconds;
        res.IndexHitFiles = hits;
        res.IndexMissFiles = misses;
        return res;
    }

    private ChunkScanResult ScanChunkForAggregate(FileChunk chunk, Prepared p, CancellationToken ct, ConcurrentBag<string> warnings)
    {
        var file = chunk.File;
        var r = new ChunkScanResult { Acc = new AggregateAccumulator(p.TzId) };
        var map = new FieldMap(file.Fields);
        var fallback = file.Date;
        try
        {
            foreach (var line in LineReaders.ReadForward(file.Path, chunk.Start, chunk.End, p.MaxLineLength, ct))
            {
                ct.ThrowIfCancellationRequested();
                r.Lines++;
                if (line.Oversized) { r.Malformed++; continue; }
                var pr = W3cParser.ParseLine(line.Text, map, file.SiteName, fallback);
                if (pr.IsHeader)
                {
                    if (pr.NewFields is { Length: > 0 }) map = new FieldMap(pr.NewFields);
                    continue;
                }
                if (pr.Entry == null) { if (pr.Malformed) r.Malformed++; continue; }
                var e = pr.Entry;
                e.FilePath = file.Path;
                var ticks = e.Timestamp.Ticks;
                if (ticks < r.MinTicks) r.MinTicks = ticks;
                if (ticks > r.MaxTicks) r.MaxTicks = ticks;
                if (p.Filter.Matches(e)) r.Acc.Add(e);
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            warnings.Add($"读取 {file.Name} 失败：{ex.Message}");
            r.Failed = true;
        }
        return r;
    }

    /// <summary>用于导出/AI 抽样的全量流式枚举（无 limit，遵循游标）。</summary>
    public async IAsyncEnumerable<LogEntry> StreamAsync(QueryRequest req, [EnumeratorCancellation] CancellationToken ct)
    {
        var p = Prepare(req, useCursor: true);
        foreach (var file in p.Files)
        {
            ct.ThrowIfCancellationRequested();
            long? endOffset = null;
            long startOffset = 0;
            if (p.Cursor != null && string.Equals(file.Path, p.Cursor.File, StringComparison.OrdinalIgnoreCase))
            {
                if (p.Desc) { if (p.Cursor.Offset <= 0) continue; endOffset = p.Cursor.Offset; }
                else startOffset = p.Cursor.Offset;
            }

            var map = new FieldMap(file.Fields);
            var fallback = file.Date;
            IEnumerable<LogLine> lines = p.Desc
                ? LineReaders.ReadReverse(file.Path, endOffset, p.MaxLineLength, ct)
                : LineReaders.ReadForward(file.Path, startOffset, p.MaxLineLength, ct);

            foreach (var line in lines)
            {
                ct.ThrowIfCancellationRequested();
                if (line.Oversized) continue;
                var pr = W3cParser.ParseLine(line.Text, map, file.SiteName, fallback);
                if (pr.IsHeader)
                {
                    if (!p.Desc && pr.NewFields is { Length: > 0 }) map = new FieldMap(pr.NewFields);
                    continue;
                }
                if (pr.Entry == null) continue;
                var e = pr.Entry;
                e.FilePath = file.Path;
                e.LineStartOffset = line.StartOffset;
                e.LineEndOffset = line.EndOffset;
                if (!p.Filter.Matches(e)) continue;
                yield return e;
            }
            await Task.Yield();
        }
    }

    public static (DateTimeOffset? from, DateTimeOffset? to) ParseRange(string? from, string? to, string tzId)
    {
        var tz = TimeZones.Resolve(tzId);
        DateTimeOffset? f = null, t = null;
        if (!string.IsNullOrWhiteSpace(from) && TryParseLocal(from, tz, out var fd)) f = fd;
        if (!string.IsNullOrWhiteSpace(to) && TryParseLocal(to, tz, out var td)) t = td;
        return (f, t);
    }

    private static bool TryParseLocal(string s, TimeZoneInfo tz, out DateTimeOffset result)
    {
        result = default;
        if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out var dt))
        {
            if (dt.Kind == DateTimeKind.Utc) { result = new DateTimeOffset(dt); return true; }
            var unspecified = DateTime.SpecifyKind(dt, DateTimeKind.Unspecified);
            if (tz.IsInvalidTime(unspecified)) unspecified = unspecified.AddHours(1);
            result = new DateTimeOffset(unspecified, tz.GetUtcOffset(unspecified));
            return true;
        }
        return false;
    }

    public static string EncodeCursor(string file, long offset, string dir)
    {
        var raw = $"{file}|{offset}|{dir}";
        return Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(raw));
    }

    private static bool TryDecodeCursor(string cursor, out QueryCursor result)
    {
        result = new QueryCursor();
        try
        {
            var raw = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(cursor));
            var idx = raw.LastIndexOf('|');
            if (idx <= 0) return false;
            var dir = raw[(idx + 1)..];
            var rest = raw[..idx];
            var idx2 = rest.LastIndexOf('|');
            if (idx2 <= 0) return false;
            if (!long.TryParse(rest[(idx2 + 1)..], out var offset)) return false;
            result = new QueryCursor { File = rest[..idx2], Offset = offset, Direction = dir };
            return true;
        }
        catch { return false; }
    }

    public sealed class ScanState
    {
        public long Malformed;
        public long Lines;
        public long Files;
        public bool Truncated;
        public bool Complete;
        public long MinTicks = long.MaxValue;
        public long MaxTicks = long.MinValue;

        public void Observe(DateTime ts) => ObserveTicks(ts.Ticks, ts.Ticks);

        public void ObserveTicks(long minTicks, long maxTicks)
        {
            if (minTicks == long.MaxValue || maxTicks == long.MinValue) return;
            long cur;
            while (minTicks < (cur = Interlocked.Read(ref MinTicks)))
                if (Interlocked.CompareExchange(ref MinTicks, minTicks, cur) == cur) break;
            while (maxTicks > (cur = Interlocked.Read(ref MaxTicks)))
                if (Interlocked.CompareExchange(ref MaxTicks, maxTicks, cur) == cur) break;
        }
    }
}

public sealed class QueryException : Exception
{
    public QueryException(string message) : base(message) { }
}

public sealed class AggregateAccumulator
{
    private long _total, _s2, _s3, _s4, _s5, _so;
    private long _tSum, _tCount, _tMin = long.MaxValue, _tMax = long.MinValue;
    private long _bytesSent;
    private long _threatTotal;
    // 非法请求按状态分类计数：索引 2/3/4/5 = 2xx/3xx/4xx/5xx，0 = 其它/无状态
    private readonly long[] _threatStatus = new long[6];
    private readonly Dictionary<string, long> _threatCats = new(StringComparer.Ordinal);
    private readonly Dictionary<long, long> _threatTimeline = new();
    // 返回 2xx 的非法请求 URL（= 疑似真被后端处理/已得手或真暴露），限量防爆
    private readonly Dictionary<string, (long Count, int Status, string Category)> _threatSuccess = new(StringComparer.Ordinal);
    private const int MaxThreatSuccess = 4000;
    private readonly Dictionary<int, long> _times = new();
    private readonly Dictionary<string, long> _urls = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _ips = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _uas = new(StringComparer.Ordinal);
    private readonly Dictionary<int, long> _status = new();
    private readonly Dictionary<long, (long Count, long Errors)> _timeline = new();
    private readonly Dictionary<string, IpAgg> _ipAgg = new(StringComparer.Ordinal);
    private readonly Dictionary<string, BotAgg> _botAgg = new(StringComparer.Ordinal);
    private readonly Dictionary<string, SiteAgg> _siteAgg = new(StringComparer.Ordinal);
    private readonly Dictionary<string, UrlAgg> _urlAgg = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _methodAgg = new(StringComparer.Ordinal);
    private readonly long[] _hourCount = new long[24];
    private readonly long[] _hourErrors = new long[24];
    private readonly TimeZoneInfo _tz;
    private long _lastMinuteUtc = long.MinValue;
    private long _lastMinuteLocal = long.MinValue;

    private sealed class IpAgg
    {
        public long Count;
        public long Errors;
        public long NotFound404;
        public string BotCategory = "";
        public string BotLabel = "";
        public string BotName = "";
        public string UserAgent = "";
        public bool IsBot;
        public long ThreatCount;
        public string ThreatCategory = "";
        public DateTime LastTime;
    }

    private sealed class BotAgg
    {
        public string Category = "";
        public string Label = "";
        public string Name = "";
        public long Count;
        public long Errors;
        public readonly HashSet<string> Ips = new(StringComparer.Ordinal);
        public string SampleUa = "";
    }

    private sealed class SiteAgg
    {
        public string Site = "";
        public long Count;
        public long Errors4xx;
        public long Errors5xx;
        public long BytesSent;
        public long TimeSum;
        public long TimeCount;
        public readonly HashSet<string> Ips = new(StringComparer.Ordinal);
    }

    private sealed class UrlAgg
    {
        public string Url = "";
        public long Count;
        public long Errors;
        public long TimeSum;
        public long TimeCount;
        public long MaxMs;
        public long SlowCount;
        public long BytesSent;
    }

    public AggregateAccumulator(string tzId)
    {
        _tz = TimeZones.Resolve(tzId);
    }

    /// <summary>把 UTC 时间戳转换为所在时区的分钟序号（避免热路径上的字符串格式化）。</summary>
    private long ToLocalMinute(long utcTicks)
    {
        if (utcTicks == _lastMinuteUtc) return _lastMinuteLocal;
        var utc = new DateTime((utcTicks / TimeSpan.TicksPerMinute) * TimeSpan.TicksPerMinute, DateTimeKind.Utc);
        var offset = _tz.GetUtcOffset(utc);
        var localMinute = (utc.Ticks + offset.Ticks) / TimeSpan.TicksPerMinute;
        _lastMinuteUtc = utcTicks;
        _lastMinuteLocal = localMinute;
        return localMinute;
    }

    public void Add(LogEntry e)
    {
        _total++;
        bool isError = false;
        bool is404 = false;
        if (e.Status.HasValue)
        {
            var s = e.Status.Value;
            if (s >= 200 && s < 300) _s2++;
            else if (s >= 300 && s < 400) _s3++;
            else if (s >= 400 && s < 500) _s4++;
            else if (s >= 500 && s < 600) _s5++;
            else _so++;
            Increment(_status, s);
            isError = s >= 400;
            is404 = s == 404;
        }
        else _so++;

        if (e.TimeTakenMs.HasValue)
        {
            var t = e.TimeTakenMs.Value;
            _tSum += t;
            _tCount++;
            if (t < _tMin) _tMin = t;
            if (t > _tMax) _tMax = t;
            var bucket = (int)Math.Min(t / 5, 100000);
            Increment(_times, bucket);
        }

        if (e.BytesSent.HasValue) _bytesSent += e.BytesSent.Value;

        var threat = ThreatDetector.Detect(e);
        if (threat.IsThreat)
        {
            _threatTotal++;
            Increment(_threatCats, threat.Category);
            var sc = e.Status.HasValue ? Math.Clamp(e.Status.Value / 100, 0, 5) : 0;
            _threatStatus[sc]++;
            if (sc == 2 && e.Status >= 200 && e.Status < 300)
            {
                var u = e.Url; if (u.Length > 120) u = u[..120];
                if (_threatSuccess.TryGetValue(u, out var suc))
                    _threatSuccess[u] = (suc.Count + 1, suc.Status, suc.Category);
                else if (_threatSuccess.Count < MaxThreatSuccess)
                    _threatSuccess[u] = (1, e.Status.Value, threat.Category);
            }
        }

        if (!string.IsNullOrEmpty(e.UriStem)) Increment(_urls, e.UriStem);
        if (!string.IsNullOrEmpty(e.ClientIp)) Increment(_ips, e.ClientIp);
        if (!string.IsNullOrEmpty(e.UserAgent)) Increment(_uas, e.UserAgent);
        if (!string.IsNullOrEmpty(e.Method)) Increment(_methodAgg, e.Method);

        // 站点维度
        var siteName = string.IsNullOrEmpty(e.Site) ? "(未知)" : e.Site;
        if (!_siteAgg.TryGetValue(siteName, out var sa))
        {
            sa = new SiteAgg { Site = siteName };
            _siteAgg[siteName] = sa;
        }
        sa.Count++;
        if (isError) { if (e.Status >= 500) sa.Errors5xx++; else sa.Errors4xx++; }
        if (e.BytesSent.HasValue) sa.BytesSent += e.BytesSent.Value;
        if (e.TimeTakenMs.HasValue) { sa.TimeSum += e.TimeTakenMs.Value; sa.TimeCount++; }
        if (!string.IsNullOrEmpty(e.ClientIp)) sa.Ips.Add(e.ClientIp);

        // URL 性能与错误维度
        if (!string.IsNullOrEmpty(e.UriStem))
        {
            if (!_urlAgg.TryGetValue(e.UriStem, out var ua))
            {
                ua = new UrlAgg { Url = e.UriStem };
                _urlAgg[e.UriStem] = ua;
            }
            ua.Count++;
            if (isError) ua.Errors++;
            if (e.TimeTakenMs.HasValue)
            {
                var t = e.TimeTakenMs.Value;
                ua.TimeSum += t;
                ua.TimeCount++;
                if (t > ua.MaxMs) ua.MaxMs = t;
                if (t >= 1000) ua.SlowCount++;
            }
            if (e.BytesSent.HasValue) ua.BytesSent += e.BytesSent.Value;
        }

        var bot = BotDetector.ClassifyCached(e.UserAgent);
        if (!string.IsNullOrEmpty(e.ClientIp))
        {
            if (!_ipAgg.TryGetValue(e.ClientIp, out var ia))
            {
                ia = new IpAgg
                {
                    BotCategory = bot.Category,
                    BotLabel = bot.Label,
                    BotName = bot.Name,
                    UserAgent = e.UserAgent,
                    IsBot = bot.IsBot,
                };
                _ipAgg[e.ClientIp] = ia;
            }
            ia.Count++;
            if (isError) ia.Errors++;
            if (is404) ia.NotFound404++;
            if (threat.IsThreat) { ia.ThreatCount++; if (string.IsNullOrEmpty(ia.ThreatCategory)) ia.ThreatCategory = threat.Category; }
            if (e.Timestamp > ia.LastTime) ia.LastTime = e.Timestamp;
            // 同一 IP 若出现多个 UA，以更明确的爬虫类型为准
            if (!ia.IsBot && bot.IsBot)
            {
                ia.IsBot = true;
                ia.BotCategory = bot.Category;
                ia.BotLabel = bot.Label;
                ia.BotName = bot.Name;
                ia.UserAgent = e.UserAgent;
            }
        }

        if (bot.IsBot)
        {
            if (!_botAgg.TryGetValue(bot.Category, out var ba))
            {
                ba = new BotAgg { Category = bot.Category, Label = bot.Label, Name = bot.Name, SampleUa = e.UserAgent };
                _botAgg[bot.Category] = ba;
            }
            ba.Count++;
            if (isError) ba.Errors++;
            if (!string.IsNullOrEmpty(e.ClientIp)) ba.Ips.Add(e.ClientIp);
        }

        var minute = ToLocalMinute(e.Timestamp.Ticks);
        _timeline.TryGetValue(minute, out var cur);
        _timeline[minute] = (cur.Count + 1, cur.Errors + (isError ? 1 : 0));
        if (threat.IsThreat) Increment(_threatTimeline, minute);

        var local = new DateTime(minute * TimeSpan.TicksPerMinute, DateTimeKind.Unspecified);
        var hour = local.Hour;
        _hourCount[hour]++;
        if (isError) _hourErrors[hour]++;
    }

    private static void Increment<TKey>(Dictionary<TKey, long> d, TKey key) where TKey : notnull
    {
        d.TryGetValue(key, out var v);
        d[key] = v + 1;
    }

    /// <summary>导出为可序列化快照，用于按文件统计索引。</summary>
    public FileStatsSnapshot ExportSnapshot() => new()
    {
        Total = _total, S2 = _s2, S3 = _s3, S4 = _s4, S5 = _s5, SO = _so,
        TSum = _tSum, TCount = _tCount, TMin = _tMin, TMax = _tMax, BytesSent = _bytesSent,
        ThreatTotal = _threatTotal,
        ThreatStatus = (long[])_threatStatus.Clone(),
        ThreatSuccess = _threatSuccess.Select(kv => new ThreatUrlSnapshot { Url = kv.Key, Count = kv.Value.Count, Status = kv.Value.Status, Category = kv.Value.Category }).ToList(),
        ThreatCats = new Dictionary<string, long>(_threatCats, StringComparer.Ordinal),
        HourCount = (long[])_hourCount.Clone(), HourErrors = (long[])_hourErrors.Clone(),
        Times = new Dictionary<int, long>(_times),
        Urls = new Dictionary<string, long>(_urls, StringComparer.Ordinal),
        Ips = new Dictionary<string, long>(_ips, StringComparer.Ordinal),
        Uas = new Dictionary<string, long>(_uas, StringComparer.Ordinal),
        Status = new Dictionary<int, long>(_status),
        Methods = new Dictionary<string, long>(_methodAgg, StringComparer.Ordinal),
        Timeline = _timeline.Select(kv => new TimelineSnapshot { Minute = kv.Key, Count = kv.Value.Count, Errors = kv.Value.Errors, Threat = _threatTimeline.TryGetValue(kv.Key, out var th) ? th : 0 }).ToList(),
        IpAgg = _ipAgg.Select(kv => new IpAggSnapshot
        {
            Ip = kv.Key, Count = kv.Value.Count, Errors = kv.Value.Errors, NotFound404 = kv.Value.NotFound404,
            BotCategory = kv.Value.BotCategory, BotLabel = kv.Value.BotLabel, BotName = kv.Value.BotName,
            UserAgent = kv.Value.UserAgent, IsBot = kv.Value.IsBot, LastTimeTicks = kv.Value.LastTime.Ticks,
            ThreatCount = kv.Value.ThreatCount, ThreatCategory = kv.Value.ThreatCategory,
        }).ToList(),
        BotAgg = _botAgg.Select(kv => new BotAggSnapshot
        {
            Category = kv.Value.Category, Label = kv.Value.Label, Name = kv.Value.Name,
            Count = kv.Value.Count, Errors = kv.Value.Errors, SampleUa = kv.Value.SampleUa,
            Ips = kv.Value.Ips.ToList(),
        }).ToList(),
        SiteAgg = _siteAgg.Select(kv => new SiteAggSnapshot
        {
            Site = kv.Value.Site, Count = kv.Value.Count, Errors4xx = kv.Value.Errors4xx, Errors5xx = kv.Value.Errors5xx,
            BytesSent = kv.Value.BytesSent, TimeSum = kv.Value.TimeSum, TimeCount = kv.Value.TimeCount,
            Ips = kv.Value.Ips.ToList(),
        }).ToList(),
        UrlAgg = _urlAgg.Select(kv => new UrlAggSnapshot
        {
            Url = kv.Value.Url, Count = kv.Value.Count, Errors = kv.Value.Errors, TimeSum = kv.Value.TimeSum,
            TimeCount = kv.Value.TimeCount, MaxMs = kv.Value.MaxMs, SlowCount = kv.Value.SlowCount, BytesSent = kv.Value.BytesSent,
        }).ToList(),
    };

    /// <summary>从快照恢复累加器。</summary>
    public static AggregateAccumulator FromSnapshot(FileStatsSnapshot s, string tzId)
    {
        var acc = new AggregateAccumulator(tzId)
        {
            _total = s.Total, _s2 = s.S2, _s3 = s.S3, _s4 = s.S4, _s5 = s.S5, _so = s.SO,
            _tSum = s.TSum, _tCount = s.TCount, _tMin = s.TMin, _tMax = s.TMax, _bytesSent = s.BytesSent,
            _threatTotal = s.ThreatTotal,
        };
        foreach (var kv in s.ThreatCats) acc._threatCats[kv.Key] = kv.Value;
        if (s.ThreatStatus is { Length: 6 }) Array.Copy(s.ThreatStatus, acc._threatStatus, 6);
        foreach (var tu in s.ThreatSuccess) if (acc._threatSuccess.Count < MaxThreatSuccess) acc._threatSuccess[tu.Url] = (tu.Count, tu.Status, tu.Category);
        foreach (var kv in s.Times) acc._times[kv.Key] = kv.Value;
        foreach (var kv in s.Urls) acc._urls[kv.Key] = kv.Value;
        foreach (var kv in s.Ips) acc._ips[kv.Key] = kv.Value;
        foreach (var kv in s.Uas) acc._uas[kv.Key] = kv.Value;
        foreach (var kv in s.Status) acc._status[kv.Key] = kv.Value;
        foreach (var kv in s.Methods) acc._methodAgg[kv.Key] = kv.Value;
        foreach (var t in s.Timeline)
        {
            acc._timeline[t.Minute] = (t.Count, t.Errors);
            if (t.Threat > 0) acc._threatTimeline[t.Minute] = t.Threat;
        }
        foreach (var ip in s.IpAgg)
        {
            acc._ipAgg[ip.Ip] = new IpAgg
            {
                Count = ip.Count, Errors = ip.Errors, NotFound404 = ip.NotFound404,
                BotCategory = ip.BotCategory, BotLabel = ip.BotLabel, BotName = ip.BotName,
                UserAgent = ip.UserAgent, IsBot = ip.IsBot,
                ThreatCount = ip.ThreatCount, ThreatCategory = ip.ThreatCategory,
                LastTime = ip.LastTimeTicks > 0 ? new DateTime(ip.LastTimeTicks, DateTimeKind.Utc) : default,
            };
        }
        foreach (var b in s.BotAgg)
        {
            var ba = new BotAgg { Category = b.Category, Label = b.Label, Name = b.Name, Count = b.Count, Errors = b.Errors, SampleUa = b.SampleUa };
            foreach (var ip in b.Ips) ba.Ips.Add(ip);
            acc._botAgg[b.Category] = ba;
        }
        foreach (var st in s.SiteAgg)
        {
            var sa = new SiteAgg
            {
                Site = st.Site, Count = st.Count, Errors4xx = st.Errors4xx, Errors5xx = st.Errors5xx,
                BytesSent = st.BytesSent, TimeSum = st.TimeSum, TimeCount = st.TimeCount,
            };
            foreach (var ip in st.Ips) sa.Ips.Add(ip);
            acc._siteAgg[st.Site] = sa;
        }
        foreach (var u in s.UrlAgg)
        {
            acc._urlAgg[u.Url] = new UrlAgg
            {
                Url = u.Url, Count = u.Count, Errors = u.Errors, TimeSum = u.TimeSum,
                TimeCount = u.TimeCount, MaxMs = u.MaxMs, SlowCount = u.SlowCount, BytesSent = u.BytesSent,
            };
        }
        if (s.HourCount is { Length: 24 }) Array.Copy(s.HourCount, acc._hourCount, 24);
        if (s.HourErrors is { Length: 24 }) Array.Copy(s.HourErrors, acc._hourErrors, 24);
        return acc;
    }

    public void MergeFrom(AggregateAccumulator other)
    {
        _total += other._total;
        _s2 += other._s2; _s3 += other._s3; _s4 += other._s4; _s5 += other._s5; _so += other._so;
        _tSum += other._tSum; _tCount += other._tCount;
        _bytesSent += other._bytesSent;
        _threatTotal += other._threatTotal;
        for (int i = 0; i < 6; i++) _threatStatus[i] += other._threatStatus[i];
        foreach (var kv in other._threatSuccess)
        {
            if (_threatSuccess.TryGetValue(kv.Key, out var tcur)) _threatSuccess[kv.Key] = (tcur.Count + kv.Value.Count, tcur.Status, tcur.Category);
            else if (_threatSuccess.Count < MaxThreatSuccess) _threatSuccess[kv.Key] = kv.Value;
        }
        foreach (var kv in other._threatCats) { _threatCats.TryGetValue(kv.Key, out var v); _threatCats[kv.Key] = v + kv.Value; }
        foreach (var kv in other._threatTimeline) { _threatTimeline.TryGetValue(kv.Key, out var v); _threatTimeline[kv.Key] = v + kv.Value; }
        if (other._tCount > 0)
        {
            if (other._tMin < _tMin) _tMin = other._tMin;
            if (other._tMax > _tMax) _tMax = other._tMax;
        }
        foreach (var kv in other._times) { _times.TryGetValue(kv.Key, out var v); _times[kv.Key] = v + kv.Value; }
        foreach (var kv in other._urls) { _urls.TryGetValue(kv.Key, out var v); _urls[kv.Key] = v + kv.Value; }
        foreach (var kv in other._ips) { _ips.TryGetValue(kv.Key, out var v); _ips[kv.Key] = v + kv.Value; }
        foreach (var kv in other._uas) { _uas.TryGetValue(kv.Key, out var v); _uas[kv.Key] = v + kv.Value; }
        foreach (var kv in other._status) { _status.TryGetValue(kv.Key, out var v); _status[kv.Key] = v + kv.Value; }
        foreach (var kv in other._timeline)
        {
            _timeline.TryGetValue(kv.Key, out var cur);
            _timeline[kv.Key] = (cur.Count + kv.Value.Count, cur.Errors + kv.Value.Errors);
        }
        foreach (var kv in other._ipAgg)
        {
            if (!_ipAgg.TryGetValue(kv.Key, out var ia))
            {
                _ipAgg[kv.Key] = new IpAgg
                {
                    Count = kv.Value.Count, Errors = kv.Value.Errors, NotFound404 = kv.Value.NotFound404,
                    BotCategory = kv.Value.BotCategory, BotLabel = kv.Value.BotLabel, BotName = kv.Value.BotName,
                    UserAgent = kv.Value.UserAgent, IsBot = kv.Value.IsBot, LastTime = kv.Value.LastTime,
                    ThreatCount = kv.Value.ThreatCount, ThreatCategory = kv.Value.ThreatCategory,
                };
            }
            else
            {
                ia.Count += kv.Value.Count;
                ia.Errors += kv.Value.Errors;
                ia.NotFound404 += kv.Value.NotFound404;
                ia.ThreatCount += kv.Value.ThreatCount;
                if (string.IsNullOrEmpty(ia.ThreatCategory)) ia.ThreatCategory = kv.Value.ThreatCategory;
                if (kv.Value.LastTime > ia.LastTime) ia.LastTime = kv.Value.LastTime;
                if (!ia.IsBot && kv.Value.IsBot)
                {
                    ia.IsBot = true;
                    ia.BotCategory = kv.Value.BotCategory;
                    ia.BotLabel = kv.Value.BotLabel;
                    ia.BotName = kv.Value.BotName;
                    ia.UserAgent = kv.Value.UserAgent;
                }
            }
        }
        foreach (var kv in other._botAgg)
        {
            if (!_botAgg.TryGetValue(kv.Key, out var ba))
            {
                ba = new BotAgg { Category = kv.Value.Category, Label = kv.Value.Label, Name = kv.Value.Name, SampleUa = kv.Value.SampleUa };
                _botAgg[kv.Key] = ba;
            }
            ba.Count += kv.Value.Count;
            ba.Errors += kv.Value.Errors;
            foreach (var ip in kv.Value.Ips) ba.Ips.Add(ip);
        }
        foreach (var kv in other._siteAgg)
        {
            if (!_siteAgg.TryGetValue(kv.Key, out var sa))
            {
                sa = new SiteAgg { Site = kv.Key };
                _siteAgg[kv.Key] = sa;
            }
            sa.Count += kv.Value.Count;
            sa.Errors4xx += kv.Value.Errors4xx;
            sa.Errors5xx += kv.Value.Errors5xx;
            sa.BytesSent += kv.Value.BytesSent;
            sa.TimeSum += kv.Value.TimeSum;
            sa.TimeCount += kv.Value.TimeCount;
            foreach (var ip in kv.Value.Ips) sa.Ips.Add(ip);
        }
        foreach (var kv in other._urlAgg)
        {
            if (!_urlAgg.TryGetValue(kv.Key, out var ua))
            {
                ua = new UrlAgg { Url = kv.Key };
                _urlAgg[kv.Key] = ua;
            }
            ua.Count += kv.Value.Count;
            ua.Errors += kv.Value.Errors;
            ua.TimeSum += kv.Value.TimeSum;
            ua.TimeCount += kv.Value.TimeCount;
            if (kv.Value.MaxMs > ua.MaxMs) ua.MaxMs = kv.Value.MaxMs;
            ua.SlowCount += kv.Value.SlowCount;
            ua.BytesSent += kv.Value.BytesSent;
        }
        foreach (var kv in other._methodAgg) { _methodAgg.TryGetValue(kv.Key, out var v); _methodAgg[kv.Key] = v + kv.Value; }
        for (int i = 0; i < 24; i++)
        {
            _hourCount[i] += other._hourCount[i];
            _hourErrors[i] += other._hourErrors[i];
        }
    }

    public AggregateResult Build(QueryService.ScanState state, ConcurrentBag<string> warnings, string tzId, IpGeoService? geo = null)
    {
        var res = new AggregateResult
        {
            Total = _total,
            ScannedLines = state.Lines,
            MalformedLines = state.Malformed,
            ScannedFiles = state.Files,
            Status2xx = _s2,
            Status3xx = _s3,
            Status4xx = _s4,
            Status5xx = _s5,
            StatusOther = _so,
            TimeAvgMs = _tCount > 0 ? _tSum / _tCount : null,
            TimeMinMs = _tCount > 0 ? _tMin : null,
            TimeMaxMs = _tCount > 0 ? _tMax : null,
            TotalBytesSent = _bytesSent,
            UniqueIps = _ipAgg.Count,
            UniqueUrls = _urls.Count,
            TopUrls = _urls.OrderByDescending(kv => kv.Value).Take(20).Select(kv => new CountItem { Key = kv.Key, Count = kv.Value }).ToList(),
            TopClientIps = _ips.OrderByDescending(kv => kv.Value).Take(20).Select(kv => new CountItem { Key = kv.Key, Count = kv.Value }).ToList(),
            TopUserAgents = _uas.OrderByDescending(kv => kv.Value).Take(10).Select(kv => new CountItem { Key = kv.Key, Count = kv.Value }).ToList(),
            BotStats = _botAgg.Values
                .OrderByDescending(b => b.Count)
                .Select(b => new BotStat { Category = b.Category, Label = b.Label, Name = b.Name, Count = b.Count, Errors = b.Errors, UniqueIps = b.Ips.Count, SampleUa = b.SampleUa })
                .ToList(),
            BotCategoryCounts = _botAgg.Values
                .GroupBy(b => b.Category)
                .Select(g => new CountItem { Key = g.Key, Count = g.Sum(x => x.Count) })
                .OrderByDescending(x => x.Count)
                .ToList(),
            BotRequests = _botAgg.Values.Sum(b => b.Count),
            BrowserRequests = _total - _botAgg.Values.Sum(b => b.Count),
            SiteStats = _siteAgg.Values
                .OrderByDescending(s => s.Count)
                .Select(s => new SiteStat
                {
                    Site = s.Site,
                    Count = s.Count,
                    Errors4xx = s.Errors4xx,
                    Errors5xx = s.Errors5xx,
                    BytesSent = s.BytesSent,
                    AvgMs = s.TimeCount > 0 ? s.TimeSum / s.TimeCount : 0,
                    UniqueIps = s.Ips.Count,
                })
                .ToList(),
            SlowUrls = _urlAgg.Values
                .Where(u => u.TimeCount >= 1)
                .OrderByDescending(u => u.SlowCount * 1000 + u.MaxMs)
                .ThenByDescending(u => u.TimeSum / Math.Max(1, u.TimeCount))
                .Take(15)
                .Select(u => new UrlStat
                {
                    Url = u.Url,
                    Count = u.Count,
                    Errors = u.Errors,
                    AvgMs = u.TimeCount > 0 ? u.TimeSum / u.TimeCount : 0,
                    MaxMs = u.MaxMs,
                    SlowCount = u.SlowCount,
                    BytesSent = u.BytesSent,
                })
                .ToList(),
            ErrorUrls = _urlAgg.Values
                .Where(u => u.Errors > 0)
                .OrderByDescending(u => u.Errors)
                .ThenByDescending(u => u.Count)
                .Take(15)
                .Select(u => new UrlStat
                {
                    Url = u.Url,
                    Count = u.Count,
                    Errors = u.Errors,
                    AvgMs = u.TimeCount > 0 ? u.TimeSum / u.TimeCount : 0,
                    MaxMs = u.MaxMs,
                    SlowCount = u.SlowCount,
                    BytesSent = u.BytesSent,
                })
                .ToList(),
            MethodCounts = _methodAgg.OrderByDescending(kv => kv.Value).Select(kv => new CountItem { Key = kv.Key, Count = kv.Value }).ToList(),
            HourCounts = Enumerable.Range(0, 24).Select(h => new HourStat { Hour = h, Count = _hourCount[h], Errors = _hourErrors[h] }).ToList(),
            Timeline = _timeline.OrderBy(kv => kv.Key)
                .Select(kv => new TimelinePoint
                {
                    Time = DateTimeOffset.FromUnixTimeSeconds(kv.Key * 60).DateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture),
                    Count = kv.Value.Count,
                    Errors = kv.Value.Errors,
                    Threat = _threatTimeline.TryGetValue(kv.Key, out var th) ? th : 0,
                })
                .ToList(),
            ThreatCount = _threatTotal,
            Threat2xx = _threatStatus[2],
            Threat3xx = _threatStatus[3],
            Threat4xx = _threatStatus[4],
            Threat5xx = _threatStatus[5],
            ThreatOther = _threatStatus[0] + _threatStatus[1],
            ThreatCategories = _threatCats.OrderByDescending(kv => kv.Value)
                .Select(kv => new CountItem { Key = kv.Key, Count = kv.Value }).ToList(),
            Warnings = warnings.ToList(),
        };
        res.OtherRequests = Math.Max(0, res.BotRequests);

        // 高危：返回 2xx 的非法请求 URL（疑似已得手 / 真实暴露的文件）
        res.ThreatSuccessUrls = _threatSuccess
            .OrderByDescending(kv => kv.Value.Count)
            .Take(30)
            .Select(kv => new ThreatUrlStat { Url = kv.Key, Count = kv.Value.Count, Status = kv.Value.Status, Category = kv.Value.Category, Label = ThreatDetector.CategoryLabel(kv.Value.Category) })
            .ToList();

        // 非法请求发起 IP：按命中威胁数排序
        res.TopThreatIps = _ipAgg
            .Where(kv => kv.Value.ThreatCount > 0)
            .OrderByDescending(kv => kv.Value.ThreatCount)
            .Take(20)
            .Select(kv => new IpStat
            {
                Ip = kv.Key,
                Count = kv.Value.Count,
                Errors = kv.Value.Errors,
                Location = geo?.GetLocation(kv.Key) ?? "",
                BotCategory = kv.Value.BotCategory,
                BotLabel = kv.Value.BotLabel,
                BotName = kv.Value.BotName,
                UserAgent = kv.Value.UserAgent,
                IsBot = kv.Value.IsBot,
                ThreatCount = kv.Value.ThreatCount,
                ThreatCategory = kv.Value.ThreatCategory,
                ThreatLabel = ThreatDetector.CategoryLabel(kv.Value.ThreatCategory),
                LastTime = TimeZones.ToLocalString(kv.Value.LastTime, tzId),
            })
            .ToList();

        // IP 明细：按请求数排序，附带归属地与爬虫类型，最多返回 100 条
        res.TopIps = _ipAgg
            .OrderByDescending(kv => kv.Value.Count)
            .Take(100)
            .Select(kv => new IpStat
            {
                Ip = kv.Key,
                Count = kv.Value.Count,
                Errors = kv.Value.Errors,
                Location = geo?.GetLocation(kv.Key) ?? "",
                BotCategory = kv.Value.BotCategory,
                BotLabel = kv.Value.BotLabel,
                BotName = kv.Value.BotName,
                UserAgent = kv.Value.UserAgent,
                IsBot = kv.Value.IsBot,
                LastTime = TimeZones.ToLocalString(kv.Value.LastTime, tzId),
            })
            .ToList();

        // 产生 404 最多的 IP（用于发现扫描/死链）
        res.NotFoundIps = _ipAgg
            .Where(kv => kv.Value.NotFound404 > 0)
            .OrderByDescending(kv => kv.Value.NotFound404)
            .Take(15)
            .Select(kv => new IpStat
            {
                Ip = kv.Key,
                Count = kv.Value.NotFound404,
                Errors = kv.Value.Errors,
                Location = geo?.GetLocation(kv.Key) ?? "",
                BotCategory = kv.Value.BotCategory,
                BotLabel = kv.Value.BotLabel,
                BotName = kv.Value.BotName,
                UserAgent = kv.Value.UserAgent,
                IsBot = kv.Value.IsBot,
                LastTime = TimeZones.ToLocalString(kv.Value.LastTime, tzId),
            })
            .ToList();

        // 状态码分类计数
        res.StatusCounts = _status.OrderBy(kv => kv.Key).Select(kv => new CountItem { Key = kv.Key.ToString(), Count = kv.Value }).ToList();

        if (_tCount > 0)
        {
            var sorted = _times.OrderBy(kv => kv.Key).ToList();
            long[] p = { 50, 95, 99 };
            var result = new long[3];
            long acc = 0;
            int pi = 0;
            foreach (var kv in sorted)
            {
                acc += kv.Value;
                while (pi < 3 && acc >= _tCount * p[pi] / 100.0)
                {
                    result[pi] = kv.Key * 5L;
                    pi++;
                }
                if (pi >= 3) break;
            }
            while (pi < 3) { result[pi] = _tMax; pi++; }
            res.TimeP50Ms = result[0];
            res.TimeP95Ms = result[1];
            res.TimeP99Ms = result[2];
        }
        return res;
    }
}
