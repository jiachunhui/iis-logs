using IisLogs.Config;
using IisLogs.Geo;
using IisLogs.Logs;

namespace IisLogs.Tests;

[Collection("Threat")]
public class ThreatConfigTests
{
    private static LogEntry E(string stem, string query = "", string ip = "8.8.8.8", string site = "demo.com")
        => new() { UriStem = stem, UriQuery = query, Method = "GET", UserAgent = "Mozilla/5.0+Chrome/120", ClientIp = ip, Site = site };

    // 每个用例结束都恢复默认，避免污染同集合内的其它威胁测试
    private static ThreatInfo With(ThreatConfig cfg, LogEntry e)
    {
        try { ThreatDetector.Configure(cfg); return ThreatDetector.Detect(e); }
        finally { ThreatDetector.Configure(null); }
    }

    [Fact]
    public void IgnorePath_Suppresses_Attack_Match()
    {
        var attack = E("/legacy-export", "id=1+union+select+1,2"); // 本来是 sqli
        Assert.True(ThreatDetector.Detect(attack).IsThreat); // 默认判为威胁
        var cfg = new ThreatConfig { IgnorePaths = new List<string> { "/legacy-export" } };
        Assert.False(With(cfg, attack).IsThreat); // 忽略该路径后不算
    }

    [Fact]
    public void IgnoreIp_Prefix_Works()
    {
        var attack = E("/x", "id=1+union+select+1", ip: "10.20.30.40");
        Assert.False(With(new ThreatConfig { IgnoreIps = new List<string> { "10.20.*" } }, attack).IsThreat);
        // 不在忽略网段仍判为威胁
        Assert.True(With(new ThreatConfig { IgnoreIps = new List<string> { "10.21.*" } }, attack).IsThreat);
    }

    [Fact]
    public void IgnoreSite_Works()
    {
        var attack = E("/phpmyadmin/index.php", site: "internal.example.com");
        Assert.False(With(new ThreatConfig { IgnoreSites = new List<string> { "internal.example.com" } }, attack).IsThreat);
    }

    [Fact]
    public void CountScanner_Off_Keeps_Other_Threats()
    {
        var scanner = E("/phpmyadmin/index.php");
        var sqli = E("/p", "id=1+union+select+1,2");
        Assert.False(With(new ThreatConfig { CountScanner = false }, scanner).IsThreat); // 纯扫描不再计入
        Assert.True(With(new ThreatConfig { CountScanner = false }, sqli).IsThreat);     // 注入仍计入
        Assert.True(With(new ThreatConfig { CountScanner = true }, scanner).IsThreat);   // 打开则计入
    }

    [Fact]
    public void Enable_Off_Suppresses_Everything()
    {
        Assert.False(With(new ThreatConfig { Enable = false }, E("/p", "id=1+union+select+1,2")).IsThreat);
    }

    [Fact]
    public void Fingerprint_Defaults_And_Changes_With_Config()
    {
        ThreatDetector.Configure(null);
        var def = ThreatDetector.Fingerprint;
        var changed = new ThreatConfig { IgnorePaths = new List<string> { "/keep" } };
        ThreatDetector.Configure(changed);
        var fp1 = ThreatDetector.Fingerprint;
        ThreatDetector.Configure(changed);
        var fp2 = ThreatDetector.Fingerprint;
        ThreatDetector.Configure(null);
        var back = ThreatDetector.Fingerprint;
        Assert.Equal("default", def);
        Assert.NotEqual("default", fp1);
        Assert.Equal(fp1, fp2);   // 稳定，可作缓存键
        Assert.Equal("default", back);
    }
}
