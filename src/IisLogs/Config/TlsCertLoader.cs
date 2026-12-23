using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace IisLogs.Config;

/// <summary>
/// 加载 TLS 证书：支持 PFX/P12 文件路径、PEM 证书+私钥文件路径，
/// 也支持直接把 PEM 文本（-----BEGIN ...-----）粘贴到配置里。
/// 粘贴时换行可能丢失（单行输入框），这里会自动重新按 64 列换行。
/// </summary>
public static class TlsCertLoader
{
    private static readonly Regex PemBlock = new(
        @"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----",
        RegexOptions.Singleline | RegexOptions.Compiled);

    public static X509Certificate2 Load(string cert, string key = "")
    {
        if (string.IsNullOrWhiteSpace(cert))
            throw new InvalidOperationException("未配置 TLS 证书");

        var certText = cert.Trim();
        var keyText = (key ?? "").Trim();

        if (IsInline(certText))
            return LoadInline(certText, keyText);

        if (!File.Exists(certText))
            throw new FileNotFoundException($"证书文件不存在：{certText}（也可以直接粘贴 PEM 文本）");

        if (keyText.Length > 0 && IsInline(keyText))
        {
            // 证书是文件、私钥是粘贴的 PEM 文本
            return Create(File.ReadAllText(certText), keyText);
        }

        if (keyText.Length > 0)
        {
            if (!File.Exists(keyText))
                throw new FileNotFoundException($"私钥文件不存在：{keyText}");
            return Create(File.ReadAllText(certText), File.ReadAllText(keyText));
        }

        if (certText.EndsWith(".pem", StringComparison.OrdinalIgnoreCase)
            || certText.EndsWith(".crt", StringComparison.OrdinalIgnoreCase)
            || certText.EndsWith(".cer", StringComparison.OrdinalIgnoreCase))
        {
            var pem = File.ReadAllText(certText);
            if (pem.Contains("BEGIN CERTIFICATE", StringComparison.Ordinal))
            {
                if (!pem.Contains("PRIVATE KEY", StringComparison.Ordinal))
                    throw new InvalidOperationException("PEM 证书文件不含私钥，请同时配置私钥路径或粘贴私钥 PEM");
                return Create(pem, "");
            }
            return X509CertificateLoader.LoadCertificateFromFile(certText);
        }

        // 默认按 PFX/P12 读取（允许空密码）
        return X509CertificateLoader.LoadPkcs12FromFile(certText, null, X509KeyStorageFlags.EphemeralKeySet);
    }

    private static bool IsInline(string s)
        => s.Contains("-----BEGIN", StringComparison.Ordinal);

    private static X509Certificate2 LoadInline(string certPem, string keyPem)
    {
        if (keyPem.Length > 0 && IsInline(keyPem))
            return Create(certPem, keyPem);
        if (keyPem.Length > 0)
        {
            if (!File.Exists(keyPem))
                throw new FileNotFoundException($"私钥文件不存在：{keyPem}");
            return Create(certPem, File.ReadAllText(keyPem));
        }
        // 证书与私钥粘在同一个文本框里
        return Create(certPem, "");
    }

    private static X509Certificate2 Create(string certText, string keyText)
    {
        var certBlocks = new List<string>();
        var keyBlocks = new List<string>();
        foreach (Match m in PemBlock.Matches(certText))
            Collect(m, certBlocks, keyBlocks);
        foreach (Match m in PemBlock.Matches(keyText))
            Collect(m, certBlocks, keyBlocks);

        if (certBlocks.Count == 0)
            throw new InvalidOperationException("未找到 -----BEGIN CERTIFICATE----- 块");
        if (keyBlocks.Count == 0)
            throw new InvalidOperationException("缺少私钥：请同时粘贴 -----BEGIN PRIVATE KEY-----（或 RSA/EC PRIVATE KEY）PEM，或配置包含私钥的 PFX");

        var loaded = X509Certificate2.CreateFromPem(string.Join("\n", certBlocks), string.Join("\n", keyBlocks));
        return EnsureUsable(loaded);
    }

    /// <summary>
    /// Windows 的 SChannel 不支持 CreateFromPem 产生的临时私钥句柄，会导致 TLS 握手直接断开；
    /// 通过 PKCS12 重新导入一次，让私钥落到系统密钥容器中。
    /// </summary>
    private static X509Certificate2 EnsureUsable(X509Certificate2 cert)
    {
        if (!OperatingSystem.IsWindows()) return cert;
        var pfx = cert.Export(X509ContentType.Pkcs12);
        cert.Dispose();
        return X509CertificateLoader.LoadPkcs12(pfx, null);
    }

    private static void Collect(Match m, List<string> certs, List<string> keys)
    {
        var label = m.Groups[1].Value;
        var body = Regex.Replace(m.Groups[2].Value, @"\s+", "");
        var sb = new StringBuilder();
        sb.Append("-----BEGIN ").Append(label).Append("-----\n");
        for (int i = 0; i < body.Length; i += 64)
            sb.Append(body, i, Math.Min(64, body.Length - i)).Append('\n');
        sb.Append("-----END ").Append(label).Append("-----");
        var block = sb.ToString();
        if (label.Contains("CERTIFICATE", StringComparison.Ordinal)) certs.Add(block);
        else if (label.Contains("PRIVATE KEY", StringComparison.Ordinal)) keys.Add(block);
    }

    public static string Describe(X509Certificate2 cert)
        => $"主题={cert.Subject} 到期={cert.NotAfter:yyyy-MM-dd} 含私钥={(cert.HasPrivateKey ? "是" : "否")}";
}
