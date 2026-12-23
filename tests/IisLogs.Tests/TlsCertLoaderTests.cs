using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using IisLogs.Config;

namespace IisLogs.Tests;

public class TlsCertLoaderTests
{
    private static (string certPem, string keyPem) MakePem()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return (cert.ExportCertificatePem(), rsa.ExportPkcs8PrivateKeyPem());
    }

    [Fact]
    public void Load_InlinePemText()
    {
        var (certPem, keyPem) = MakePem();
        using var cert = TlsCertLoader.Load(certPem, keyPem);
        Assert.True(cert.HasPrivateKey);
        Assert.Contains("CN=localhost", cert.Subject);
    }

    [Fact]
    public void Load_InlinePemText_SingleLinePasted()
    {
        var (certPem, keyPem) = MakePem();
        // 模拟单行输入框粘贴：换行丢失
        var certOneLine = certPem.Replace("\r", "").Replace("\n", "");
        var keyOneLine = keyPem.Replace("\r", "").Replace("\n", "");
        using var cert = TlsCertLoader.Load(certOneLine, keyOneLine);
        Assert.True(cert.HasPrivateKey);
    }

    [Fact]
    public void Load_CombinedPemInCertField()
    {
        var (certPem, keyPem) = MakePem();
        using var cert = TlsCertLoader.Load(certPem + "\n" + keyPem);
        Assert.True(cert.HasPrivateKey);
    }

    [Fact]
    public void Load_PemFiles()
    {
        var dir = Path.Combine(Path.GetTempPath(), "iislogs-tls-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var (certPem, keyPem) = MakePem();
            var certPath = Path.Combine(dir, "cert.pem");
            var keyPath = Path.Combine(dir, "key.pem");
            File.WriteAllText(certPath, certPem);
            File.WriteAllText(keyPath, keyPem);
            using var cert = TlsCertLoader.Load(certPath, keyPath);
            Assert.True(cert.HasPrivateKey);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Load_PemWithoutKey_Throws()
    {
        var (certPem, _) = MakePem();
        var ex = Assert.Throws<InvalidOperationException>(() => TlsCertLoader.Load(certPem));
        Assert.Contains("私钥", ex.Message);
    }

    [Fact]
    public void Load_PlainTextAsPath_ThrowsWithClearMessage()
    {
        var ex = Assert.Throws<FileNotFoundException>(() => TlsCertLoader.Load("D:\\not-exist\\cert.pem", ""));
        Assert.Contains("证书文件不存在", ex.Message);
    }
}
