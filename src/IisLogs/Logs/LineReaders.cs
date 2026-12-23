using System.Text;

namespace IisLogs.Logs;

public readonly record struct LogLine(string Text, long StartOffset, long EndOffset, bool Oversized);

public static class LineReaders
{
    private const int BlockSize = 256 * 1024;

    public static IEnumerable<LogLine> ReadForward(string path, long startOffset, int maxLineBytes, CancellationToken ct)
        => ReadForward(path, startOffset, long.MaxValue, maxLineBytes, ct);

    public static IEnumerable<LogLine> ReadForward(string path, long startOffset, long endOffset, int maxLineBytes, CancellationToken ct)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.SequentialScan);
        if (startOffset > fs.Length) yield break;
        fs.Seek(startOffset, SeekOrigin.Begin);

        var buf = new byte[BlockSize];
        var partial = new MemoryStream(4096);
        bool oversize = false;
        long baseOffset = startOffset;
        long lineStart = startOffset;
        bool first = startOffset == 0;
        long limit = Math.Min(endOffset, fs.Length);

        int n;
        while ((n = fs.Read(buf, 0, buf.Length)) > 0)
        {
            ct.ThrowIfCancellationRequested();
            int idx = 0;
            while (idx < n)
            {
                int nl = Array.IndexOf(buf, (byte)'\n', idx, n - idx);
                if (nl < 0)
                {
                    AppendPartial(partial, buf, idx, n - idx, maxLineBytes, ref oversize);
                    break;
                }

                byte[] lineBytes;
                if (partial.Length == 0 && !oversize)
                {
                    lineBytes = new byte[nl - idx];
                    Buffer.BlockCopy(buf, idx, lineBytes, 0, lineBytes.Length);
                }
                else
                {
                    AppendPartial(partial, buf, idx, nl - idx, maxLineBytes, ref oversize);
                    lineBytes = partial.ToArray();
                    partial.SetLength(0);
                }

                int len = lineBytes.Length;
                if (len > 0 && lineBytes[len - 1] == '\r') len--;
                string text = oversize ? "" : LineDecoder.Decode(lineBytes, 0, len);
                if (first)
                {
                    if (text.Length > 0 && text[0] == '\uFEFF') text = text[1..];
                    first = false;
                }
                long lineEnd = baseOffset + nl + 1;
                if (lineStart >= limit) yield break;
                yield return new LogLine(text, lineStart, lineEnd, oversize);
                oversize = false;
                lineStart = lineEnd;
                idx = nl + 1;
            }
            baseOffset += n;
            if (baseOffset >= limit) yield break;
        }
        // 文件末尾没有换行的半行不返回，避免读到 IIS 正在写入的不完整记录
    }

    private static void AppendPartial(MemoryStream partial, byte[] buf, int offset, int count, int maxLineBytes, ref bool oversize)
    {
        if (oversize) return;
        if (partial.Length + count > maxLineBytes)
        {
            oversize = true;
            partial.SetLength(0);
            return;
        }
        partial.Write(buf, offset, count);
    }

    public static IEnumerable<LogLine> ReadReverse(string path, long? endOffset, int maxLineBytes, CancellationToken ct)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.RandomAccess);
        long len = fs.Length;
        if (len == 0) yield break;

        long end;
        if (endOffset.HasValue)
        {
            end = Math.Clamp(endOffset.Value, 0, len);
            if (end == 0) yield break;
            if (end == len)
            {
                // 若文件末尾是半行，回退到最后一个换行之后
                end = FindLastCompleteLineEnd(fs, len);
                if (end == 0) yield break;
            }
        }
        else
        {
            end = FindLastCompleteLineEnd(fs, len);
            if (end == 0) yield break;
        }

        long pos = end;
        byte[] carry = Array.Empty<byte>();
        var block = new byte[BlockSize];

        while (pos > 0)
        {
            ct.ThrowIfCancellationRequested();
            int size = (int)Math.Min(block.Length, pos);
            long start = pos - size;
            fs.Seek(start, SeekOrigin.Begin);
            ReadExactly(fs, block, size);

            byte[] data;
            if (carry.Length == 0)
            {
                data = new byte[size];
                Buffer.BlockCopy(block, 0, data, 0, size);
            }
            else
            {
                data = new byte[size + carry.Length];
                Buffer.BlockCopy(block, 0, data, 0, size);
                Buffer.BlockCopy(carry, 0, data, size, carry.Length);
            }

            int p = data.Length;
            byte[] nextCarry = Array.Empty<byte>();
            while (p > 0)
            {
                int nl = Array.LastIndexOf(data, (byte)'\n', p - 1, p);
                if (nl < 0)
                {
                    if (start == 0)
                    {
                        // 文件开头的最后一段
                        var firstSeg = TrimCr(data, 0, p);
                        if (firstSeg.Length > 0)
                            yield return new LogLine(LineDecoder.Decode(firstSeg), 0, p, false);
                    }
                    else
                    {
                        nextCarry = new byte[p];
                        Buffer.BlockCopy(data, 0, nextCarry, 0, p);
                    }
                    break;
                }

                int segStart = nl + 1;
                int segLen = p - segStart;
                if (segLen > 0)
                {
                    var seg = TrimCr(data, segStart, segLen);
                    if (seg.Length > 0)
                    {
                        long lineStart = start + segStart;
                        yield return new LogLine(LineDecoder.Decode(seg), lineStart, start + p, false);
                    }
                }
                p = nl;
            }
            carry = nextCarry;
            pos = start;
        }
    }

    private static ReadOnlySpan<byte> TrimCr(byte[] data, int offset, int count)
    {
        if (count > 0 && data[offset + count - 1] == (byte)'\r') count--;
        return data.AsSpan(offset, count);
    }

    private static void ReadExactly(FileStream fs, byte[] buf, int count)
    {
        int read = 0;
        while (read < count)
        {
            int n = fs.Read(buf, read, count - read);
            if (n <= 0) throw new EndOfStreamException();
            read += n;
        }
    }

    private static long FindLastCompleteLineEnd(FileStream fs, long len)
    {
        // 找到最后一个 '\n'，返回其后的位置；没有换行返回 0
        var buf = new byte[64 * 1024];
        long pos = len;
        while (pos > 0)
        {
            int size = (int)Math.Min(buf.Length, pos);
            long start = pos - size;
            fs.Seek(start, SeekOrigin.Begin);
            ReadExactly(fs, buf, size);
            int idx = Array.LastIndexOf(buf, (byte)'\n', size - 1, size);
            if (idx >= 0) return start + idx + 1;
            pos = start;
        }
        return 0;
    }
}
