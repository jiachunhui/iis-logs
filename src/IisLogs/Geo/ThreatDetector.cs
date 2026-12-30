using System.Text;
using System.Text.RegularExpressions;
using IisLogs.Logs;

namespace IisLogs.Geo;

public readonly record struct ThreatInfo(bool IsThreat, string Category, string Label, string Severity, string Reason)
{
    public static readonly ThreatInfo None = new(false, "", "", "", "");
}

/// <summary>
/// 基于特征的非法/攻击请求识别：SQL 注入、XSS、目录穿越、命令注入、WebShell 与敏感文件探测、
/// 漏洞扫描器、可疑 HTTP 方法、攻击工具 UA。对 URL 的原始形态与百分号解码形态同时匹配，
/// 以捕获 %2e%2e、%27、%3cscript 之类编码绕过。仅做单条请求特征判断，命中即返回最高优先级类别。
/// </summary>
public static class ThreatDetector
{
    public const string SqlI = "sqli";
    public const string Xss = "xss";
    public const string Traversal = "traversal";
    public const string CmdI = "cmdinj";
    public const string Webshell = "webshell";
    public const string Scanner = "scanner";
    public const string BadMethod = "badmethod";
    public const string BadUa = "badua";

    // 命中优先级：越靠前越优先作为主类别
    private static readonly string[] Priority = { SqlI, CmdI, Webshell, Traversal, Xss, BadUa, Scanner, BadMethod };

    private static readonly RegexOptions Rx = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled;

    // 快速触发字符：解码后 URL 含其一才跑正则，降低普通请求的开销。
    // 刻意不含 . = & 这类普通查询串里高频出现的字符。
    private static readonly char[] TriggerChars =
        { '\'', '"', '<', '>', '(', ')', ';', '|', '$', '`', '\\', '%' };

    // 强特征字面量（已小写，对 raw + decoded 合并串做 IndexOf）
    private static readonly (string Cat, string Reason, string[] Needles)[] LiteralRules =
    {
        (SqlI, "SQL 注入关键字", new[]
        {
            "union select", "union all select", "union distinct select", "information_schema",
            "xp_cmdshell", "sp_executesql", "waitfor delay", "sleep(", "benchmark(", "load_file(",
            "into outfile", "into dumpfile", "group_concat(", "concat_ws(", "extractvalue(", "updatexml(",
            "pg_sleep(", "@@version", "table_name from", "column_name from", "0x28", "0x756e696f6e",
            // 布尔同语式统一带前导空格，避免 "for 1=1"/"monitor 1=1" 这类正常文本误报
            " or 1=1", " or 1 = 1", " and 1=1", " or 0=0", " or true--", " or '1'='1", " having 1=1", "admin'--",
            // 不放入 ' or / " or / ' and 这类裸词组合——正常搜索 "词A" OR "词B"、don't or ... 会误报；只保留带比较/同语式的强特征
            " or 2>1", " and 2>1", "1'='1", "'='1", "%27%20or%20%27", "%27%20and%20%27",
        }),
        (Xss, "XSS 注入特征", new[]
        {
            "<script", "</script", "javascript:", "vbscript:", "onerror=", "onload=", "onclick=", "onmouseover=",
            "onfocus=", "onanimationstart=", "onbeforescriptexecute=", "<svg", "<iframe", "<object", "<embed",
            "document.cookie", "window.location", "location.href", "srcdoc=", "formaction=", "data:text/html",
        }),
        (Traversal, "目录穿越特征", new[]
        {
            // 只认真正的上级目录：../ ..\ \..\ ..%2f %2e%2e 多重点；单独的 ./ %2e/ .%2f 属正常相对路径，不判穿越
            "../", "..\\", "\\..\\", "..%2f", "..%5c", "%2e%2e", "....//", "..../", "..%c0%af", "..%c1%9c", "%2e%2e%2f",
            // 去掉裸 \windows\（正常搜索 "C:\Windows\..." 会误报）；真穿越带 ../ 或 win.ini 等仍能命中
            "/etc/passwd", "/etc/shadow", "boot.ini", "win.ini", "system.ini", "/proc/self", "/dev/stdin",
            "%00", "\0",
        }),
        (CmdI, "命令注入特征", new[]
        {
            "${jndi:", "ldap://", "rmi://", "cmd.exe", "/bin/bash", "/bin/sh", "/bin/nc", "/bin/cat",
            "-enc ", "/dev/tcp", "$(", ";cat ", "|cat ", "|/bin/", ";wget ", ";curl ", ";whoami",
            "|wget ", "|curl ", "nslookup ", "cat /etc/", "/etc/passwd;", "&&cat", "||cat", ";id;", "|id|",
        }),
        (Webshell, "WebShell / 敏感文件", new[]
        {
            "webshell", "cmd.asp", "shell.asp", "sunway", "uplize", "tunnel.jsp", "cmdjsp",
            "b374k", "c99.php", "r57.php", "wso.php", "backdoor", "eval(base64", "base64_decode", "assert(",
            "system(", "passthru(", "shell_exec", "proc_open", "pcntl_", "/.env", "wp-config.php", "/web.config",
            "/.git/", "/.svn/", "/.ds_store", "/.bash_history", "/id_rsa", "/.htaccess", "access.log.bak",
            "database.mdb", "/data.mdb", "/db.mdb", ".sql.gz", "backup.zip", "backup.sql", "/www.zip", "/web.zip",
            "/shell.php", "/sql.php", "/mm.php", "/maloy.php", "/lawok.php",
            // 内存马 / 一句话（蚁剑、冰蝎常把执行代码塞进 URL）
            "httpcontext.current", "shared sub new", "eval(request", "execute(request", "wscript.shell",
            "server.createobject(\"wscript", "cmdstring", "process.start", "web.config?=", "#if+then",
        }),
        (Scanner, "漏洞扫描 / 探测路径", new[]
        {
            // 数据库/容器/中间件管理面板（IIS 业务站点自身几乎不会出现，出现即探测）
            "/phpmyadmin", "/myadmin", "/pma/", "/adminer", "/mysql/", "/webmail/",
            "/manager/html", "/manager/text", "/host-manager", "/jmx-console", "/web-console",
            "/actuator", "/druid/", "/solr/admin", "/vendor/phpunit", "/phpunit", "/phpinfo",
            // 常见漏洞利用路径（非自身技术栈，IIS 业务站点上基本只有机器人才会请求）
            "/setup.cgi", "/boaform", "/gponform", "/login.uap", "/struts/action", "/servlet/", "/cgi-bin/",
            "/server-status", "/server-info", "/wpscan", "/xmlrpc.php", "/wp-login", "/wp-admin",
            "/wp-content/plugins/duplicator",
            // 富文本编辑器：只匹配其被利用的控制器，不再匹配整个目录名（避免站点自身上传/静态资源误报）
            "/ueditor/net/controller", "/ueditor/jsp/controller", "/kindeditor/asp/upload_json",
            "/kindeditor/net/upload_json", "/fckeditor/_samples", "/ewebeditor/admin", "/dialog/admin",
        }),
    };

    // 需要正则的组合特征
    private static readonly (string Cat, string Reason, Regex Rx)[] RegexRules =
    {
        // 只认「or/and + 数字比较同语式」(or 1=1 / 'or '1'='1')；裸 or/and 或 "词" OR "词" 不算，避免正常搜索误报
        (SqlI, "SQL 布尔/报错注入", new Regex("\\b(or|and)\\b[\\s\"']+\\d+[\\s\"']*(=|<>|>=|<=|>|<)[\\s\"']*\\d", Rx)),
        (SqlI, "SQL 注释/堆叠", new Regex(@"(\-\-|/\*!|;)\s*(drop|delete|insert|update|select|union)\b|\bunion\b[\s/+]*\bselect\b|/\*\w+\*/", Rx)),
        (Xss, "XSS 标签/事件", new Regex(@"<\s*(script|img|svg|iframe|a|body|input|object|details|marquee)\b|%3cscript|&#x?0*3c", Rx)),
        // 分隔符只认 ; | 反引号（不含 &，否则 ?a=1&id=5 会误判）；后跟明确命令词才算
        (CmdI, "命令拼接/管道", new Regex("[;|`]\\s*(cat|ls|wget|curl|nc|bash|sh|whoami|chmod|passwd|uname)\\b", Rx)),
        // 只认上级目录真实出现或超长编码绕过；不再把单纯 %25xx 双编码当穿越
        (Traversal, "多重/异常编码穿越", new Regex(@"\.\./\.\.|\.\.%2f|%c0%af|%e0%80%af|%2e%2e%2f", Rx)),
    };

    // 攻击工具 / 扫描器 User-Agent
    private static readonly Regex AttackUaRx = new(
        @"sqlmap|nikto|nuclei|nmap|masscan|zgrab|dirsearch|acunetix|appscan|nessus|openvas|wpscan|awvs|netsparker|webinspect|havij|w3af|arachni|whatweb|brutesa|china[ _]?chopper|蚁剑|冰蝎|哥斯拉|godzilla|scapy|hydra|medusa|dirbuster|gobuster|wfuzz|httpclient exploit|curl/.*(?:-d|--data|shell)",
        Rx);

    private static readonly HashSet<string> StandardMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "CONNECT",
    };

    // 静态资源后缀：这类请求即便命中「编辑器/后台目录名」也多半是站点自身资源，不按探测处理
    private static readonly HashSet<string> StaticExts = new(StringComparer.OrdinalIgnoreCase)
    {
        "jpg","jpeg","png","gif","bmp","webp","avif","svg","ico","cur","jfif","heic","tiff","tif",
        "css","js","mjs","map","woff","woff2","ttf","otf","eot",
        "mp4","webm","ogg","mp3","wav","flac","m4a","m4v","mov","avi","mkv","swf","flv","ts","wma","mid","midi",
    };

    private static bool IsStaticAsset(string? stem)
    {
        if (string.IsNullOrEmpty(stem)) return false;
        int slash = stem.LastIndexOf('/');
        var name = slash >= 0 ? stem[(slash + 1)..] : stem;
        int dot = name.LastIndexOf('.');
        if (dot < 0 || dot == name.Length - 1) return false;
        var ext = name[(dot + 1)..];
        return ext.Length <= 6 && StaticExts.Contains(ext);
    }

    // ===== 运行期可配置（由 Program 从 config.yaml 的 threat 段注入）=====
    private static volatile bool _enable = true;
    private static volatile bool _countScanner = true;
    private static string[] _ignorePaths = Array.Empty<string>();
    private static string[] _ignoreIps = Array.Empty<string>();
    private static string[] _ignoreIpsPrefix = Array.Empty<string>();
    private static string[] _ignoreSites = Array.Empty<string>();

    public static void Configure(Config.ThreatConfig? t)
    {
        if (t == null) { _enable = true; _countScanner = true; _ignorePaths = _ignoreIps = _ignoreIpsPrefix = _ignoreSites = Array.Empty<string>(); Fingerprint = "default"; return; }
        _enable = t.Enable;
        _countScanner = t.CountScanner;
        _ignorePaths = (t.IgnorePaths ?? new()).Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim().ToLowerInvariant()).Distinct().ToArray();
        var ips = (t.IgnoreIps ?? new()).Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()).ToList();
        _ignoreIps = ips.Where(s => !s.EndsWith("*")).ToArray();
        _ignoreIpsPrefix = ips.Where(s => s.EndsWith("*")).Select(s => s[..^1]).ToArray();
        _ignoreSites = (t.IgnoreSites ?? new()).Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()).ToArray();
        var sig = $"{_enable}|{_countScanner}|" + string.Join(",", _ignorePaths.Select(s => s.Length + ":" + s)) + "|" +
                  string.Join(",", _ignoreIps.Concat(_ignoreIpsPrefix).OrderBy(s => s, StringComparer.Ordinal)) + "|" +
                  string.Join(",", _ignoreSites.OrderBy(s => s, StringComparer.Ordinal));
        Fingerprint = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(sig)))[..16];
    }

    /// <summary>威胁识别配置指纹：随忽略/开关变化而变，用于让按文件统计缓存失效重算。</summary>
    public static string Fingerprint { get; private set; } = "default";

    private static bool IsIgnored(LogEntry e, string hay)
    {
        if (!string.IsNullOrEmpty(e.Site))
            foreach (var s in _ignoreSites)
                if (string.Equals(s, e.Site, StringComparison.OrdinalIgnoreCase)) return true;
        var ip = e.ClientIp;
        if (!string.IsNullOrEmpty(ip))
        {
            foreach (var x in _ignoreIps) if (string.Equals(x, ip, StringComparison.OrdinalIgnoreCase)) return true;
            foreach (var p in _ignoreIpsPrefix) if (ip.StartsWith(p, StringComparison.OrdinalIgnoreCase)) return true;
        }
        if (_ignorePaths.Length > 0 && hay.Length > 0)
            foreach (var p in _ignorePaths)
                if (hay.Contains(p, StringComparison.Ordinal)) return true;
        return false;
    }

    public static ThreatInfo Detect(LogEntry e)
    {
        string hay;
        try
        {
            var raw = string.IsNullOrEmpty(e.UriQuery) ? e.UriStem : e.UriStem + "?" + e.UriQuery;
            var decoded = PercentDecode(raw);
            hay = decoded == raw ? raw.ToLowerInvariant() : (raw + " " + decoded).ToLowerInvariant();
        }
        catch
        {
            hay = ((e.UriStem ?? "") + " " + (e.UriQuery ?? "")).ToLowerInvariant();
        }

        if (!_enable) return ThreatInfo.None;
        if (IsIgnored(e, hay)) return ThreatInfo.None;

        var hits = new List<(string Cat, string Reason)>(2);

        // 请求的是图片/CSS/JS/字体等静态资源时，不再按「目录名」判为扫描/WebShell 探测
        // （例如站点自身 /ueditor/net/upload/image/xxx.png 的死链图片，属正常访问）。
        // SQL注入 / XSS / 命令注入 / 目录穿越 仍照常检测——payload 常直接塞在图片 URL 里。
        bool staticAsset = IsStaticAsset(e.UriStem);

        // URL 类特征
        foreach (var (cat, reason, needles) in LiteralRules)
        {
            if (staticAsset && (cat == Scanner || cat == Webshell)) continue;
            foreach (var n in needles)
            {
                if (hay.Contains(n, StringComparison.Ordinal)) { hits.Add((cat, reason)); break; }
            }
        }
        if (hay.Length > 0 && HasTrigger(hay))
        {
            foreach (var (cat, reason, rx) in RegexRules)
            {
                try { if (rx.IsMatch(hay)) hits.Add((cat, reason)); }
                catch (RegexMatchTimeoutException) { }
            }
        }

        // HTTP 方法
        var m = (e.Method ?? "").Trim();
        if (m.Length > 0 && (m.Equals("TRACE", StringComparison.OrdinalIgnoreCase) || m.Equals("CONNECT", StringComparison.OrdinalIgnoreCase) || !StandardMethods.Contains(m)))
            hits.Add((BadMethod, $"可疑方法 {m}"));

        // User-Agent
        if (!string.IsNullOrWhiteSpace(e.UserAgent) && AttackUaRx.IsMatch(e.UserAgent))
            hits.Add((BadUa, "攻击/扫描工具 UA"));

        // 关闭「计入扫描探测」后，仅命中 scanner 的请求不再算作非法（其它攻击类型不受影响）
        if (!_countScanner)
            hits.RemoveAll(h => h.Cat == Scanner);

        if (hits.Count == 0) return ThreatInfo.None;
        return PickPrimary(hits);
    }

    private static ThreatInfo PickPrimary(List<(string Cat, string Reason)> hits)
    {
        string bestCat = hits[0].Cat;
        int bestRank = int.MaxValue;
        var reason = hits[0].Reason;
        var cats = new HashSet<string>(StringComparer.Ordinal);
        foreach (var h in hits)
        {
            cats.Add(h.Cat);
            var rank = Array.IndexOf(Priority, h.Cat);
            if (rank >= 0 && rank < bestRank) { bestRank = rank; bestCat = h.Cat; reason = h.Reason; }
        }
        // 附加类别（除主类别外）拼进 reason，方便看到全部命中类型
        var others = cats.Where(c => c != bestCat).Select(CategoryLabel);
        var label = CategoryLabel(bestCat);
        var full = reason;
        if (others.Any()) full += "；另命中：" + string.Join("、", others);
        return new ThreatInfo(true, bestCat, label, SeverityOf(bestCat), full);
    }

    private static bool HasTrigger(string s)
    {
        foreach (var c in TriggerChars)
            if (s.IndexOf(c) >= 0) return true;
        return false;
    }

    public static string CategoryLabel(string category) => category switch
    {
        SqlI => "SQL 注入",
        Xss => "XSS 跨站",
        Traversal => "目录穿越",
        CmdI => "命令注入",
        Webshell => "WebShell/敏感文件",
        Scanner => "漏洞扫描探测",
        BadMethod => "可疑 HTTP 方法",
        BadUa => "攻击工具 UA",
        _ => "其他可疑",
    };

    public static string SeverityLabel(string severity) => severity switch
    {
        "high" => "高危",
        "medium" => "中危",
        _ => "低危",
    };

    public static string SeverityOf(string category) => category switch
    {
        SqlI or Xss or CmdI or Traversal or Webshell or BadUa => "high",
        Scanner or BadMethod => "medium",
        _ => "low",
    };

    /// <summary>解码 %XX 序列（UTF-8 / GBK 兼容），仅用于威胁匹配，异常时回退原文。</summary>
    private static string PercentDecode(string s)
    {
        if (string.IsNullOrEmpty(s) || (!s.Contains('%') && !s.Contains('+'))) return s;
        try
        {
            var bytes = new List<byte>(s.Length);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '%' && i + 2 < s.Length && TryHex(s[i + 1], out var h1) && TryHex(s[i + 2], out var h2))
                {
                    bytes.Add((byte)((h1 << 4) | h2));
                    i += 2;
                }
                else if (c == '+')
                {
                    bytes.Add((byte)' ');
                }
                else if (c < 128)
                {
                    bytes.Add((byte)c);
                }
                else
                {
                    bytes.AddRange(Encoding.UTF8.GetBytes(c.ToString()));
                }
            }
            return LineDecoder.Decode(bytes.ToArray(), 0, bytes.Count);
        }
        catch
        {
            return s;
        }
    }

    private static bool TryHex(char c, out int value)
    {
        if (c >= '0' && c <= '9') { value = c - '0'; return true; }
        if (c >= 'a' && c <= 'f') { value = c - 'a' + 10; return true; }
        if (c >= 'A' && c <= 'F') { value = c - 'A' + 10; return true; }
        value = 0;
        return false;
    }
}
