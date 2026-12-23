using System.Net;
using System.Net.Sockets;

namespace IisLogs.Ai;

/// <summary>
/// AI 接口地址安全校验：只允许 http/https，拒绝 localhost、环回、内网、链路本地和保留地址，
/// 防止通过修改 Base URL 让服务端访问本机或内网资源（SSRF）。
/// </summary>
public static class AiUrlGuard
{
    public static bool TryValidate(string? baseUrl, out string error)
    {
        error = "";
        if (string.IsNullOrWhiteSpace(baseUrl))
        {
            error = "未配置 AI Base URL";
            return false;
        }
        if (!Uri.TryCreate(baseUrl.Trim(), UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            error = "AI Base URL 必须以 http:// 或 https:// 开头";
            return false;
        }
        if (string.IsNullOrWhiteSpace(uri.Host))
        {
            error = "AI Base URL 缺少主机名";
            return false;
        }

        var host = uri.Host.Trim('[', ']');
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
        {
            error = "AI Base URL 不允许指向本机地址（localhost）";
            return false;
        }

        IPAddress[] addresses;
        if (IPAddress.TryParse(host, out var literal))
        {
            addresses = new[] { literal };
        }
        else
        {
            try { addresses = Dns.GetHostAddresses(host); }
            catch (Exception ex)
            {
                error = "无法解析 AI Base URL 主机名：" + ex.Message;
                return false;
            }
        }
        if (addresses.Length == 0)
        {
            error = "无法解析 AI Base URL 主机名";
            return false;
        }
        foreach (var a in addresses)
        {
            if (IsBlocked(a))
            {
                error = "AI Base URL 不允许指向本机、内网或保留地址";
                return false;
            }
        }
        return true;
    }

    public static bool IsBlocked(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address)) return true;

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            if (b[0] == 0) return true;                                   // 0.0.0.0/8
            if (b[0] == 10) return true;                                  // 10.0.0.0/8
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;    // 100.64.0.0/10 CGNAT
            if (b[0] == 127) return true;                                 // 127.0.0.0/8
            if (b[0] == 169 && b[1] == 254) return true;                  // 169.254.0.0/16
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;     // 172.16.0.0/12
            if (b[0] == 192 && b[1] == 0 && b[2] == 0) return true;       // 192.0.0.0/24
            if (b[0] == 192 && b[1] == 0 && b[2] == 2) return true;       // TEST-NET-1
            if (b[0] == 192 && b[1] == 168) return true;                  // 192.168.0.0/16
            if (b[0] == 198 && (b[1] == 18 || b[1] == 19)) return true;   // benchmarking
            if (b[0] == 198 && b[1] == 51 && b[2] == 100) return true;    // TEST-NET-2
            if (b[0] == 203 && b[1] == 0 && b[2] == 113) return true;     // TEST-NET-3
            if (b[0] >= 224) return true;                                 // multicast / reserved / broadcast
            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.IPv6Loopback)) return true;
            if (address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6Multicast) return true;
            var b = address.GetAddressBytes();
            if ((b[0] & 0xFE) == 0xFC) return true;                       // fc00::/7 unique local
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8) return true; // documentation
            return false;
        }
        return true;
    }
}
