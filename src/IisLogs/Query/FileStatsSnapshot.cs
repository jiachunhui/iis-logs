namespace IisLogs.Query;

/// <summary>单个日志文件的聚合快照，可序列化到磁盘供后续查询复用。</summary>
public sealed class FileStatsSnapshot
{
    public int Schema { get; set; } = FileStatsIndex.SchemaVersion;
    public string FilePath { get; set; } = "";
    public long Size { get; set; }
    public long LastWriteTicks { get; set; }
    public string TimeZone { get; set; } = "";
    public int MaxLineLength { get; set; }
    public string ThreatFp { get; set; } = "";

    // 文件数据范围与扫描计数
    public long Lines { get; set; }
    public long Malformed { get; set; }
    public long MinTicks { get; set; } = long.MaxValue;
    public long MaxTicks { get; set; } = long.MinValue;
    public bool Complete { get; set; } = true;

    // 标量统计
    public long Total { get; set; }
    public long S2 { get; set; }
    public long S3 { get; set; }
    public long S4 { get; set; }
    public long S5 { get; set; }
    public long SO { get; set; }
    public long TSum { get; set; }
    public long TCount { get; set; }
    public long TMin { get; set; } = long.MaxValue;
    public long TMax { get; set; } = long.MinValue;
    public long BytesSent { get; set; }
    public long ThreatTotal { get; set; }
    public long[] ThreatStatus { get; set; } = new long[6];
    public List<ThreatUrlSnapshot> ThreatSuccess { get; set; } = new();
    public long[] HourCount { get; set; } = new long[24];
    public long[] HourErrors { get; set; } = new long[24];

    // 维度
    public Dictionary<int, long> Times { get; set; } = new();
    public Dictionary<string, long> Urls { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string, long> Ips { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string, long> Uas { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<int, long> Status { get; set; } = new();
    public Dictionary<string, long> Methods { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string, long> ThreatCats { get; set; } = new(StringComparer.Ordinal);
    public List<TimelineSnapshot> Timeline { get; set; } = new();
    public List<IpAggSnapshot> IpAgg { get; set; } = new();
    public List<BotAggSnapshot> BotAgg { get; set; } = new();
    public List<SiteAggSnapshot> SiteAgg { get; set; } = new();
    public List<UrlAggSnapshot> UrlAgg { get; set; } = new();
}

public sealed class TimelineSnapshot
{
    public long Minute { get; set; }
    public long Count { get; set; }
    public long Errors { get; set; }
    public long Threat { get; set; }
}

public sealed class ThreatUrlSnapshot
{
    public string Url { get; set; } = "";
    public long Count { get; set; }
    public int Status { get; set; }
    public string Category { get; set; } = "";
}

public sealed class IpAggSnapshot
{
    public string Ip { get; set; } = "";
    public long Count { get; set; }
    public long Errors { get; set; }
    public long NotFound404 { get; set; }
    public string BotCategory { get; set; } = "";
    public string BotLabel { get; set; } = "";
    public string BotName { get; set; } = "";
    public string UserAgent { get; set; } = "";
    public bool IsBot { get; set; }
    public long ThreatCount { get; set; }
    public string ThreatCategory { get; set; } = "";
    public long LastTimeTicks { get; set; }
}

public sealed class BotAggSnapshot
{
    public string Category { get; set; } = "";
    public string Label { get; set; } = "";
    public string Name { get; set; } = "";
    public long Count { get; set; }
    public long Errors { get; set; }
    public string SampleUa { get; set; } = "";
    public List<string> Ips { get; set; } = new();
}

public sealed class SiteAggSnapshot
{
    public string Site { get; set; } = "";
    public long Count { get; set; }
    public long Errors4xx { get; set; }
    public long Errors5xx { get; set; }
    public long BytesSent { get; set; }
    public long TimeSum { get; set; }
    public long TimeCount { get; set; }
    public List<string> Ips { get; set; } = new();
}

public sealed class UrlAggSnapshot
{
    public string Url { get; set; } = "";
    public long Count { get; set; }
    public long Errors { get; set; }
    public long TimeSum { get; set; }
    public long TimeCount { get; set; }
    public long MaxMs { get; set; }
    public long SlowCount { get; set; }
    public long BytesSent { get; set; }
}
