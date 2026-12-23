using System.Text.Json.Serialization;

namespace IisLogs.Logs;

public sealed class LogEntry
{
    public DateTime Timestamp { get; set; }
    public string Site { get; set; } = "";
    public string ServerIp { get; set; } = "";
    public string Method { get; set; } = "";
    public string UriStem { get; set; } = "";
    public string UriQuery { get; set; } = "";
    public int? Port { get; set; }
    public string Username { get; set; } = "";
    public string ClientIp { get; set; } = "";
    public string UserAgent { get; set; } = "";
    public string Referer { get; set; } = "";
    public int? Status { get; set; }
    public int? SubStatus { get; set; }
    public long? Win32Status { get; set; }
    public long? TimeTakenMs { get; set; }
    public long? BytesSent { get; set; }
    public long? BytesReceived { get; set; }
    public string Host { get; set; } = "";
    public string Protocol { get; set; } = "";
    public Dictionary<string, string>? Extra { get; set; }

    [JsonIgnore] public string FilePath { get; set; } = "";
    [JsonIgnore] public int LineNumber { get; set; }
    [JsonIgnore] public long LineStartOffset { get; set; }
    [JsonIgnore] public long LineEndOffset { get; set; }

    [JsonIgnore]
    public string CursorKey => LineEndOffset > 0 ? $"{FilePath}|{LineEndOffset}" : $"{FilePath}|{LineStartOffset}";

    [JsonIgnore]
    public string Url => string.IsNullOrEmpty(UriQuery) ? UriStem : UriStem + "?" + UriQuery;

    [JsonIgnore]
    public string StatusClass => Status.HasValue ? (Status.Value / 100) + "xx" : "";
}

public sealed class LogFileInfo
{
    public string SiteId { get; set; } = "";
    public string SiteName { get; set; } = "";
    public string Path { get; set; } = "";
    public string Name { get; set; } = "";
    public long Size { get; set; }
    public DateTime LastWriteUtc { get; set; }
    public DateOnly Date { get; set; }
    public string[] Fields { get; set; } = Array.Empty<string>();
    public long HeaderEndOffset { get; set; }
    public int HeaderLineCount { get; set; }
    public bool IsCurrent { get; set; }
}

public sealed class LogFileMeta
{
    public string[] Fields { get; set; } = Array.Empty<string>();
    public long HeaderEndOffset { get; set; }
    public int HeaderLineCount { get; set; }
    public int DateFieldIndex { get; set; } = -1;
    public int TimeFieldIndex { get; set; } = -1;
    public string? FileDate { get; set; }
}
