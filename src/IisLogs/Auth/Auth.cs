using System.Security.Cryptography;
using System.Text;

namespace IisLogs.Auth;

public static class PasswordHasher
{
    private const int SaltSize = 16;
    private const int KeySize = 32;
    private const int Iterations = 310_000;

    public static string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var key = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, KeySize);
        return $"pbkdf2-sha256${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(key)}";
    }

    public static bool Verify(string password, string stored)
    {
        if (string.IsNullOrEmpty(stored)) return false;
        var parts = stored.Split('$');
        if (parts.Length != 4 || parts[0] != "pbkdf2-sha256") return false;
        if (!int.TryParse(parts[1], out var iterations) || iterations < 1) return false;
        try
        {
            var salt = Convert.FromBase64String(parts[2]);
            var expected = Convert.FromBase64String(parts[3]);
            var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, expected.Length);
            return CryptographicOperations.FixedTimeEquals(expected, actual);
        }
        catch
        {
            return false;
        }
    }
}

public record SessionInfo(string Token, string Username, DateTime ExpiresUtc);

public class SessionStore
{
    private readonly object _lock = new();
    private readonly Dictionary<string, SessionInfo> _sessions = new();
    private readonly TimeSpan _idle;

    public SessionStore(TimeSpan idle)
    {
        _idle = idle;
    }

    public SessionInfo Create(string username)
    {
        var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .Replace("+", "-").Replace("/", "_").TrimEnd('=');
        var info = new SessionInfo(token, username, DateTime.UtcNow.Add(_idle));
        lock (_lock) _sessions[token] = info;
        return info;
    }

    public SessionInfo? Get(string? token)
    {
        if (string.IsNullOrEmpty(token)) return null;
        lock (_lock)
        {
            if (!_sessions.TryGetValue(token, out var info)) return null;
            if (info.ExpiresUtc < DateTime.UtcNow)
            {
                _sessions.Remove(token);
                return null;
            }
            info = info with { ExpiresUtc = DateTime.UtcNow.Add(_idle) };
            _sessions[token] = info;
            return info;
        }
    }

    public void Remove(string? token)
    {
        if (string.IsNullOrEmpty(token)) return;
        lock (_lock) _sessions.Remove(token);
    }

    public void Clear()
    {
        lock (_lock) _sessions.Clear();
    }
}

public class LoginThrottle
{
    private readonly object _lock = new();
    private readonly Dictionary<string, Queue<DateTime>> _failures = new();
    private const int MaxFailures = 8;
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(10);

    public bool IsLocked(string key)
    {
        lock (_lock)
        {
            if (!_failures.TryGetValue(key, out var q)) return false;
            Prune(q);
            return q.Count >= MaxFailures;
        }
    }

    public void RecordFailure(string key)
    {
        lock (_lock)
        {
            if (!_failures.TryGetValue(key, out var q)) _failures[key] = q = new Queue<DateTime>();
            q.Enqueue(DateTime.UtcNow);
            Prune(q);
        }
    }

    public void Reset(string key)
    {
        lock (_lock) _failures.Remove(key);
    }

    private static void Prune(Queue<DateTime> q)
    {
        var cutoff = DateTime.UtcNow - Window;
        while (q.Count > 0 && q.Peek() < cutoff) q.Dequeue();
    }
}
