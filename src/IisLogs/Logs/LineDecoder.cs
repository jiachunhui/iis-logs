using System.Text;

namespace IisLogs.Logs;

/// <summary>
/// IIS 日志行解码：
/// 按空格分段逐段解码（W3C 字段以空格分隔，多字节字符的尾字节不会是 0x20，分段安全）：
/// 1) 合法 UTF-8 直接解码；
/// 2) 否则按 GB18030（兼容 GBK/GB2312）严格解码；
/// 3) 仍不合法时用 U+FFFD 替换非法字节（不会伪造 '?'）。
/// 这样即使同一行里混有不同编码的字段（如 UA 是 GBK、URL 是 UTF-8），也能各自正确解码。
/// </summary>
public static class LineDecoder
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(false, false);
    private static readonly Encoding Utf8Strict = new UTF8Encoding(false, true);
    private static readonly Encoding Gb18030Strict;
    private static readonly Encoding Gb18030Loose;

    static LineDecoder()
    {
        try
        {
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            Gb18030Strict = Encoding.GetEncoding("GB18030", EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
            Gb18030Loose = Encoding.GetEncoding("GB18030", EncoderFallback.ReplacementFallback, new DecoderReplacementFallback("\uFFFD"));
        }
        catch
        {
            Gb18030Strict = Utf8Strict;
            Gb18030Loose = Utf8NoBom;
        }
    }

    public static string Decode(byte[] bytes, int offset, int count)
    {
        if (count <= 0) return "";
        return Decode(bytes.AsSpan(offset, count));
    }

    public static string Decode(ReadOnlySpan<byte> span)
    {
        if (span.Length == 0) return "";
        if (System.Text.Unicode.Utf8.IsValid(span)) return Utf8NoBom.GetString(span);

        // 整行不是纯 UTF-8：逐段（按 0x20 空格）尝试解码，避免一个字段的坏字节影响其他字段
        var sb = new StringBuilder(span.Length);
        int start = 0;
        for (int i = 0; i <= span.Length; i++)
        {
            if (i == span.Length || span[i] == (byte)' ')
            {
                if (i > start) sb.Append(DecodeSegment(span[start..i]));
                if (i < span.Length) sb.Append(' ');
                start = i + 1;
            }
        }
        return sb.ToString();
    }

    private static string DecodeSegment(ReadOnlySpan<byte> seg)
    {
        if (System.Text.Unicode.Utf8.IsValid(seg)) return Utf8NoBom.GetString(seg);
        try { return Gb18030Strict.GetString(seg); }
        catch { return Gb18030Loose.GetString(seg); }
    }
}
