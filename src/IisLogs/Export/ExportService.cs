using System.Collections.Concurrent;
using System.Globalization;
using System.Text;
using System.Text.Json;
using IisLogs.Config;
using IisLogs.Geo;
using IisLogs.Logs;
using IisLogs.Query;

namespace IisLogs.Export;

public sealed class ExportRequest
{
    public QueryRequest Query { get; set; } = new();
    public string Format { get; set; } = "csv";
    public List<string>? Columns { get; set; }
}

public sealed class ExportJob
{
    public string Id { get; set; } = "";
    public string Format { get; set; } = "csv";
    public string Status { get; set; } = "queued";
    public DateTime CreatedUtc { get; set; }
    public DateTime? CompletedUtc { get; set; }
    public long Matched { get; set; }
    public long MaxRows { get; set; }
    public bool Truncated { get; set; }
    public string FileName { get; set; } = "";
    public long FileSize { get; set; }
    public string? Error { get; set; }
    [System.Text.Json.Serialization.JsonIgnore] public string FilePath { get; set; } = "";
    [System.Text.Json.Serialization.JsonIgnore] public CancellationTokenSource? Cts { get; set; }
}

public class ExportService
{
    private readonly QueryService _query;
    private readonly Func<AppConfig> _config;
    private readonly IpGeoService? _geo;
    private readonly ConcurrentDictionary<string, ExportJob> _jobs = new();
    private readonly string _dir;
    private readonly ILogger<ExportService> _log;

    public static readonly string[] DefaultColumns =
    {
        "timestamp", "site", "method", "url", "status", "substatus", "time_taken", "bytes_sent",
        "bytes_received", "client_ip", "client_location", "bot_name", "server_ip", "port", "username", "user_agent", "referer", "host", "protocol"
    };

    public ExportService(QueryService query, Func<AppConfig> config, ILogger<ExportService> log, IpGeoService? geo = null)
    {
        _query = query;
        _config = config;
        _log = log;
        _geo = geo;
        _dir = Path.Combine(AppPaths.DataDir, "exports");
        Directory.CreateDirectory(_dir);
        CleanupOld();
    }

    private void CleanupOld()
    {
        try
        {
            var cutoff = DateTime.UtcNow.AddHours(-24);
            foreach (var f in Directory.EnumerateFiles(_dir))
            {
                if (File.GetLastWriteTimeUtc(f) < cutoff)
                {
                    try { File.Delete(f); } catch { }
                }
            }
        }
        catch { }
    }

    public ExportJob Start(ExportRequest req, string user)
    {
        var format = (req.Format ?? "csv").Trim().ToLowerInvariant();
        if (format != "csv" && format != "jsonl") throw new ArgumentException("导出格式仅支持 csv 或 jsonl");
        var maxRows = _config().Export.MaxRows;
        var id = Guid.NewGuid().ToString("N")[..16];
        var job = new ExportJob
        {
            Id = id,
            Format = format,
            Status = "queued",
            CreatedUtc = DateTime.UtcNow,
            MaxRows = maxRows,
            FileName = $"iis-logs-{DateTime.Now:yyyyMMdd-HHmmss}-{id[..6]}.{format}",
            FilePath = Path.Combine(_dir, id + "." + format),
            Cts = new CancellationTokenSource()
        };
        req.Query.Limit = 0;
        req.Query.Cursor = null;
        if (string.IsNullOrWhiteSpace(req.Query.Sort)) req.Query.Sort = "desc";
        _jobs[id] = job;
        _ = Task.Run(() => RunJob(job, req, user));
        return job;
    }

    private async Task RunJob(ExportJob job, ExportRequest req, string user)
    {
        job.Status = "running";
        var token = job.Cts?.Token ?? CancellationToken.None;
        try
        {
            var columns = (req.Columns is { Count: > 0 } ? req.Columns : DefaultColumns.ToList())
                .Where(c => DefaultColumns.Contains(c, StringComparer.OrdinalIgnoreCase)).ToList();
            if (columns.Count == 0) columns = DefaultColumns.ToList();

            await using var fs = new FileStream(job.FilePath, FileMode.Create, FileAccess.Write, FileShare.Read, 64 * 1024, useAsync: true);
            await using var writer = new StreamWriter(fs, new UTF8Encoding(false), 64 * 1024);
            if (job.Format == "csv")
            {
                await writer.WriteAsync('\uFEFF');
                await writer.WriteLineAsync(string.Join(",", columns.Select(CsvHeader)));
            }

            var jsonOpts = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
            await foreach (var e in _query.StreamAsync(req.Query, token))
            {
                token.ThrowIfCancellationRequested();
                if (job.Format == "csv")
                    await writer.WriteLineAsync(string.Join(",", columns.Select(c => Csv(GetColumn(e, c)))));
                else
                    await writer.WriteLineAsync(JsonSerializer.Serialize(ToExportObject(e), jsonOpts));
                job.Matched++;
                if (job.Matched >= job.MaxRows)
                {
                    job.Truncated = true;
                    break;
                }
            }
            await writer.FlushAsync(token);
            job.FileSize = fs.Length;
            job.Status = "done";
            job.CompletedUtc = DateTime.UtcNow;
        }
        catch (OperationCanceledException)
        {
            job.Status = "canceled";
            job.Error = "导出已取消";
            job.CompletedUtc = DateTime.UtcNow;
        }
        catch (Exception ex)
        {
            job.Status = "failed";
            job.Error = ex.Message;
            job.CompletedUtc = DateTime.UtcNow;
            _log.LogError(ex, "导出任务失败 {JobId}", job.Id);
            try { if (File.Exists(job.FilePath)) File.Delete(job.FilePath); } catch { }
        }
    }

    private Dictionary<string, object?> ToExportObject(LogEntry e)
    {
        var bot = BotDetector.ClassifyCached(e.UserAgent);
        return new()
        {
            ["timestamp"] = e.Timestamp.ToString("O"),
            ["timestampLocal"] = TimeZones.ToLocalString(e.Timestamp, "Local"),
            ["site"] = e.Site,
            ["method"] = e.Method,
            ["url"] = e.Url,
            ["uriStem"] = e.UriStem,
            ["uriQuery"] = e.UriQuery,
            ["status"] = e.Status,
            ["substatus"] = e.SubStatus,
            ["win32Status"] = e.Win32Status,
            ["timeTakenMs"] = e.TimeTakenMs,
            ["bytesSent"] = e.BytesSent,
            ["bytesReceived"] = e.BytesReceived,
            ["clientIp"] = e.ClientIp,
            ["clientLocation"] = _geo?.GetLocation(e.ClientIp) ?? "",
            ["botCategory"] = bot.Category,
            ["botName"] = bot.Name,
            ["isBot"] = bot.IsBot,
            ["serverIp"] = e.ServerIp,
            ["port"] = e.Port,
            ["username"] = e.Username,
            ["userAgent"] = e.UserAgent,
            ["referer"] = e.Referer,
            ["host"] = e.Host,
            ["protocol"] = e.Protocol,
            ["extra"] = e.Extra,
        };
    }

    private static string CsvHeader(string col) => col switch
    {
        "time_taken" => "time_taken_ms",
        "timestamp" => "timestamp_local",
        "client_location" => "client_location",
        "bot_name" => "bot_name",
        _ => col
    };

    private string? GetColumn(LogEntry e, string col) => col switch
    {
        "timestamp" => TimeZones.ToLocalString(e.Timestamp, "Local"),
        "site" => e.Site,
        "method" => e.Method,
        "url" => e.Url,
        "status" => e.Status?.ToString(CultureInfo.InvariantCulture),
        "substatus" => e.SubStatus?.ToString(CultureInfo.InvariantCulture),
        "win32_status" => e.Win32Status?.ToString(CultureInfo.InvariantCulture),
        "time_taken" => e.TimeTakenMs?.ToString(CultureInfo.InvariantCulture),
        "bytes_sent" => e.BytesSent?.ToString(CultureInfo.InvariantCulture),
        "bytes_received" => e.BytesReceived?.ToString(CultureInfo.InvariantCulture),
        "client_ip" => e.ClientIp,
        "client_location" => _geo?.GetLocation(e.ClientIp) ?? "",
        "bot_name" => BotDetector.ClassifyCached(e.UserAgent).Name,
        "bot_label" => BotDetector.ClassifyCached(e.UserAgent).Label,
        "server_ip" => e.ServerIp,
        "port" => e.Port?.ToString(CultureInfo.InvariantCulture),
        "username" => e.Username,
        "user_agent" => e.UserAgent,
        "referer" => e.Referer,
        "host" => e.Host,
        "protocol" => e.Protocol,
        _ => ""
    };

    private static string Csv(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        // 防 CSV 公式注入：以 = + - @ 开头的值加前缀单引号
        if (value[0] is '=' or '+' or '-' or '@') value = "'" + value;
        if (value.IndexOfAny(new[] { ',', '"', '\n', '\r' }) >= 0)
            return "\"" + value.Replace("\"", "\"\"") + "\"";
        return value;
    }

    public ExportJob? Get(string id) => _jobs.TryGetValue(id, out var j) ? j : null;

    public List<ExportJob> List() => _jobs.Values.OrderByDescending(j => j.CreatedUtc).Take(50).ToList();

    public bool Cancel(string id)
    {
        if (!_jobs.TryGetValue(id, out var j)) return false;
        if (j.Status is "queued" or "running")
        {
            try { j.Cts?.Cancel(); } catch { }
            return true;
        }
        return false;
    }

    public void Remove(string id)
    {
        if (_jobs.TryRemove(id, out var j))
        {
            try { j.Cts?.Cancel(); } catch { }
            try { if (File.Exists(j.FilePath)) File.Delete(j.FilePath); } catch { }
        }
    }
}
