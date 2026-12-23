using System.Reflection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Primitives;

namespace IisLogs.Infrastructure;

/// <summary>把编译进程序集的 wwwroot 资源按相对路径暴露为 IFileProvider。</summary>
public sealed class EmbeddedFrontendProvider : IFileProvider
{
    private sealed record Entry(string RelativePath, string ResourceName, long Length, DateTimeOffset LastModified);

    private readonly Assembly _assembly;
    private readonly Dictionary<string, Entry> _files = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<Entry>> _dirs = new(StringComparer.OrdinalIgnoreCase);

    public EmbeddedFrontendProvider(Assembly assembly, string prefix = "wwwroot/")
    {
        _assembly = assembly;
        // 单文件发布时 Assembly.Location 为空，退回到进程路径
        var location = string.IsNullOrEmpty(assembly.Location) ? Environment.ProcessPath : assembly.Location;
        var lastModified = !string.IsNullOrEmpty(location) && File.Exists(location)
            ? new DateTimeOffset(File.GetLastWriteTimeUtc(location))
            : DateTimeOffset.UtcNow;
        foreach (var name in assembly.GetManifestResourceNames())
        {
            if (!name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
            var rel = name[prefix.Length..].Replace('\\', '/').TrimStart('/');
            if (rel.Length == 0) continue;
            long length = 0;
            try
            {
                using var s = assembly.GetManifestResourceStream(name);
                if (s != null) length = s.Length;
            }
            catch { }
            var entry = new Entry(rel, name, length, lastModified);
            _files[rel] = entry;

            var idx = rel.LastIndexOf('/');
            var dir = idx > 0 ? rel[..idx] : "";
            if (!_dirs.TryGetValue(dir, out var list)) _dirs[dir] = list = new List<Entry>();
            list.Add(entry);
        }
    }

    public bool HasFiles => _files.Count > 0;

    public IFileInfo GetFileInfo(string? subpath)
    {
        var rel = Normalize(subpath);
        if (rel.Length == 0) return new DirectoryInfo(this, "", _files.Count);
        if (_files.TryGetValue(rel, out var e))
            return new EmbeddedFileInfo(_assembly, e);
        if (_dirs.ContainsKey(rel)) return new DirectoryInfo(this, rel, _dirs[rel].Count);
        return new NotFoundFileInfo(rel);
    }

    public IDirectoryContents GetDirectoryContents(string? subpath)
    {
        var rel = Normalize(subpath);
        if (!_dirs.TryGetValue(rel, out var list))
            return NotFoundDirectoryContents.Singleton;
        var children = new List<IFileInfo>();
        foreach (var e in list)
        {
            var idx = e.RelativePath.LastIndexOf('/');
            var parent = idx > 0 ? e.RelativePath[..idx] : "";
            if (!string.Equals(parent, rel, StringComparison.OrdinalIgnoreCase)) continue;
            children.Add(new EmbeddedFileInfo(_assembly, e));
        }
        // 子目录
        foreach (var d in _dirs.Keys)
        {
            if (d.Length == 0) continue;
            var idx = d.LastIndexOf('/');
            var parent = idx > 0 ? d[..idx] : "";
            if (!string.Equals(parent, rel, StringComparison.OrdinalIgnoreCase)) continue;
            var name = idx > 0 ? d[(idx + 1)..] : d;
            children.Add(new DirectoryInfo(this, d, _dirs[d].Count, name));
        }
        return new DirectoryContents(children);
    }

    public IChangeToken Watch(string filter) => NullChangeToken.Singleton;

    internal IFileInfo? FindDirectory(string rel)
    {
        if (!_dirs.TryGetValue(rel, out var list)) return null;
        var idx = rel.LastIndexOf('/');
        var name = idx >= 0 ? rel[(idx + 1)..] : rel;
        return new DirectoryInfo(this, rel, list.Count, name);
    }

    private static string Normalize(string? subpath)
    {
        if (string.IsNullOrEmpty(subpath)) return "";
        return subpath.Replace('\\', '/').Trim('/');
    }

    private sealed class EmbeddedFileInfo : IFileInfo
    {
        private readonly Assembly _asm;
        private readonly Entry _e;
        public EmbeddedFileInfo(Assembly asm, Entry e) { _asm = asm; _e = e; }
        public bool Exists => true;
        public long Length => _e.Length;
        public string? PhysicalPath => null;
        public string Name => _e.RelativePath[( _e.RelativePath.LastIndexOf('/') + 1)..];
        public bool IsDirectory => false;
        public DateTimeOffset LastModified => _e.LastModified;
        public Stream CreateReadStream() => _asm.GetManifestResourceStream(_e.ResourceName) ?? Stream.Null;
    }

    private sealed class DirectoryInfo : IFileInfo
    {
        private readonly EmbeddedFrontendProvider _provider;
        private readonly string _rel;
        private readonly int _count;
        private readonly string _name;
        public DirectoryInfo(EmbeddedFrontendProvider provider, string rel, int count, string? name = null)
        {
            _provider = provider; _rel = rel; _count = count;
            _name = name ?? (rel.Length == 0 ? "" : rel[(rel.LastIndexOf('/') + 1)..]);
        }
        public bool Exists => true;
        public long Length => 0;
        public string? PhysicalPath => null;
        public string Name => _name;
        public bool IsDirectory => true;
        public DateTimeOffset LastModified => DateTimeOffset.MinValue;
        public Stream CreateReadStream() => throw new InvalidOperationException("目录不能读取为流");
    }

    private sealed class DirectoryContents : IDirectoryContents
    {
        private readonly List<IFileInfo> _items;
        public DirectoryContents(List<IFileInfo> items) { _items = items; }
        public bool Exists => true;
        public IEnumerator<IFileInfo> GetEnumerator() => _items.GetEnumerator();
        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
