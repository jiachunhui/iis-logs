using IisLogs.Config;
using IisLogs.Geo;

namespace IisLogs.Tests;

public class BotDetectorTests
{
    [Theory]
    [InlineData("Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)", BotDetector.Search, "百度")]
    [InlineData("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", BotDetector.Search, "Google")]
    [InlineData("Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", BotDetector.Search, "必应")]
    [InlineData("Sogou web spider/4.0(+http://www.sogou.com/docs/help/webmasters.htm#07)", BotDetector.Search, "搜狗")]
    [InlineData("Sogou+web+spider/4.0(+http://www.sogou.com/docs/help/webmasters.htm#07)", BotDetector.Search, "搜狗")]
    [InlineData("Mozilla/5.0 (compatible; Bytespider; spider-feedback@bytedance.com)", BotDetector.Search, "字节跳动")]
    [InlineData("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)", BotDetector.Ai, "GPTBot")]
    [InlineData("Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", BotDetector.Ai, "ClaudeBot")]
    [InlineData("Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)", BotDetector.Ai, "PerplexityBot")]
    [InlineData("Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)", BotDetector.Seo, "Ahrefs")]
    [InlineData("Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)", BotDetector.Seo, "Semrush")]
    [InlineData("Mozilla/5.0 (compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)", BotDetector.Monitor, "UptimeRobot")]
    [InlineData("curl/8.5.0", BotDetector.Script, "命令行/脚本")]
    [InlineData("python-requests/2.31.0", BotDetector.Script, "命令行/脚本")]
    [InlineData("HTTPie/3.2.2", BotDetector.Script, "命令行/脚本")]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36", BotDetector.Browser, "浏览器")]
    [InlineData("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1", BotDetector.Browser, "浏览器")]
    public void Classify_DetectsExpectedCategory(string ua, string category, string name)
    {
        var info = BotDetector.Classify(ua);
        Assert.Equal(category, info.Category);
        Assert.Equal(name, info.Name);
        Assert.Equal(category != BotDetector.Browser, info.IsBot);
    }

    [Fact]
    public void Classify_UnknownAndEmpty()
    {
        var empty = BotDetector.Classify("");
        Assert.Equal(BotDetector.Other, empty.Category);
        Assert.True(empty.IsBot);
        var unknown = BotDetector.Classify("SomeCustomClient/1.0");
        Assert.Equal(BotDetector.Other, unknown.Category);
        Assert.True(unknown.IsBot);
    }

    [Fact]
    public void ClassifyCached_ReturnsSameResult()
    {
        var a = BotDetector.ClassifyCached("curl/8.0");
        var b = BotDetector.ClassifyCached("curl/8.0");
        Assert.Equal(a, b);
    }
}

public class IpGeoServiceTests
{
    private static string FindXdb()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 8 && dir != null; i++, dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "src", "IisLogs", "Data", "ip2region_v4.xdb");
            if (File.Exists(candidate)) return candidate;
        }
        throw new FileNotFoundException("找不到 ip2region_v4.xdb");
    }

    private static IpGeoService CreateService()
    {
        var cfg = new AppConfig { Geo = new GeoConfig { Enable = true, XdbPath = FindXdb() } };
        return new IpGeoService(() => cfg);
    }

    [Fact]
    public void LoadsXdb()
    {
        var geo = CreateService();
        Assert.True(geo.Available);
        Assert.Equal("ok", geo.Status);
    }

    [Fact]
    public void PrivateAddresses()
    {
        var geo = CreateService();
        Assert.True(geo.Lookup("10.0.0.5").IsPrivate);
        Assert.True(geo.Lookup("192.168.1.1").IsPrivate);
        Assert.True(geo.Lookup("172.16.0.1").IsPrivate);
        Assert.True(geo.Lookup("127.0.0.1").IsPrivate);
        Assert.Equal("内网/保留地址", geo.Lookup("10.0.0.5").Location);
    }

    [Fact]
    public void PublicAddressHasLocation()
    {
        var geo = CreateService();
        var info = geo.Lookup("114.114.114.114");
        Assert.False(info.IsPrivate);
        Assert.NotEmpty(info.Location);
        Assert.Contains("南京", info.Location);
    }

    [Fact]
    public void InvalidAndIpv6()
    {
        var geo = CreateService();
        Assert.Equal("", geo.Lookup("not-an-ip").Location);
        Assert.Equal("", geo.Lookup("2001:db8::1").Location);
        Assert.Equal("", geo.Lookup("").Location);
    }

    [Fact]
    public void DisabledReturnsEmpty()
    {
        var cfg = new AppConfig { Geo = new GeoConfig { Enable = false } };
        var geo = new IpGeoService(() => cfg);
        Assert.False(geo.Available);
        Assert.Equal("disabled", geo.Status);
        Assert.Equal("", geo.GetLocation("114.114.114.114"));
    }
}
