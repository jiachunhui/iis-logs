using System.Collections.Concurrent;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using IisLogs.Logs;

namespace IisLogs.Query;

/// <summary>
/// 按文件统计索引：把每个日志文件的全量聚合结果（状态分布、Top URL/IP、爬虫分布、时间线等）
/// 以“路径 + 大小 + 修改时间 + 时区 + 解析配置”为标识缓存到磁盘。
/// 文件未变化且完全落在查询时间范围内时直接合并快照，不再重新扫描原始日志。
/// </summary>
public sealed class FileStatsIndex
{
    public const int SchemaVersion = 6;

    private readonly string _dir;
    private readonly ConcurrentDictionary<string, FileStatsSnapshot> _mem = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, object> _writeLocks = new(StringComparer.OrdinalIgnoreCase);

    public FileStatsIndex(string dir)
    {
        _dir = dir;
        try { Directory.CreateDirectory(_dir); } catch { }
    }

    public string DirectoryPath => _dir;

    private string PathFor(string logPath)
    {
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(logPath))).ToLowerInvariant();
        return Path.Combine(_dir, hash + ".json.gz");
    }

    /// <summary>尝试获取与当前文件标识完全匹配的快照；不匹配返回 null。</summary>
    public FileStatsSnapshot? TryGet(LogFileInfo file, string tzId, int maxLineLength, string threatFp = "default")
    {
        if (!_mem.TryGetValue(file.Path, out var snap))
        {
            snap = Load(file.Path);
            if (snap == null) return null;
            _mem[file.Path] = snap;
        }
        if (snap.Schema != SchemaVersion) return null;
        if (snap.Size != file.Size || snap.LastWriteTicks != file.LastWriteUtc.Ticks) return null;
        if (!string.Equals(snap.TimeZone, tzId, StringComparison.Ordinal)) return null;
        if (snap.MaxLineLength != maxLineLength) return null;
        if (!string.Equals(snap.ThreatFp, threatFp, StringComparison.Ordinal)) return null;
        if (!string.Equals(snap.FilePath, file.Path, StringComparison.OrdinalIgnoreCase)) return null;
        return snap;
    }

    public void Save(LogFileInfo file, string tzId, int maxLineLength, FileStatsSnapshot snap, string threatFp = "default")
    {
        snap.Schema = SchemaVersion;
        snap.FilePath = file.Path;
        snap.Size = file.Size;
        snap.LastWriteTicks = file.LastWriteUtc.Ticks;
        snap.TimeZone = tzId;
        snap.MaxLineLength = maxLineLength;
        snap.ThreatFp = threatFp;

        _mem[file.Path] = snap;
        var target = PathFor(file.Path);
        var gate = _writeLocks.GetOrAdd(file.Path, _ => new object());
        lock (gate)
        {
            try
            {
                var tmp = target + "." + Environment.ProcessId + ".tmp";
                var bytes = JsonSerializer.SerializeToUtf8Bytes(snap);
                using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var gz = new GZipStream(fs, CompressionLevel.Fastest))
                    gz.Write(bytes, 0, bytes.Length);
                File.Move(tmp, target, overwrite: true);
            }
            catch
            {
                // 索引写失败不影响查询结果
            }
        }
    }

    private FileStatsSnapshot? Load(string logPath)
    {
        var path = PathFor(logPath);
        try
        {
            if (!File.Exists(path)) return null;
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var gz = new GZipStream(fs, CompressionMode.Decompress);
            using var ms = new MemoryStream();
            gz.CopyTo(ms);
            return JsonSerializer.Deserialize<FileStatsSnapshot>(ms.GetBuffer().AsSpan(0, (int)ms.Length));
        }
        catch
        {
            return null;
        }
    }

    /// <summary>删除过期的索引文件（可选维护操作）。</summary>
    public void Clear()
    {
        _mem.Clear();
        try
        {
            foreach (var f in Directory.EnumerateFiles(_dir, "*.json.gz"))
                try { File.Delete(f); } catch { }
        }
        catch { }
    }
}
