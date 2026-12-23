using IisLogs.Ai;

namespace IisLogs.Tests;

public class AiUrlGuardTests
{
    [Theory]
    [InlineData("https://api.deepseek.com/v1")]
    [InlineData("http://8.8.8.8:8000/v1")]
    [InlineData("https://api.openai.com/v1")]
    public void Allows_PublicHttpUrls(string url)
    {
        Assert.True(AiUrlGuard.TryValidate(url, out var err), err);
    }

    [Theory]
    [InlineData("")]
    [InlineData("ftp://api.example.com/v1")]
    [InlineData("file:///C:/Windows/win.ini")]
    [InlineData("http://localhost:8080/v1")]
    [InlineData("http://127.0.0.1:8080/v1")]
    [InlineData("http://127.1.2.3/v1")]
    [InlineData("http://[::1]:8080/v1")]
    [InlineData("http://10.0.0.5/v1")]
    [InlineData("http://192.168.1.10/v1")]
    [InlineData("http://172.16.0.1/v1")]
    [InlineData("http://169.254.169.254/latest/meta-data/")]
    [InlineData("http://0.0.0.0/v1")]
    [InlineData("http://100.64.0.1/v1")]
    [InlineData("http://[fc00::1]/v1")]
    [InlineData("http://[fe80::1]/v1")]
    [InlineData("not a url")]
    public void Rejects_NonPublicOrInvalidUrls(string url)
    {
        Assert.False(AiUrlGuard.TryValidate(url, out var err));
        Assert.False(string.IsNullOrWhiteSpace(err));
    }
}
