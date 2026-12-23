using Microsoft.Data.Sqlite;

namespace IisLogs.Store;

public record AdminUser(string Username, string PasswordHash);

public record SavedFilter(long Id, string Name, string FilterJson, string Site, string CreatedAt);

public record AuditEntry(long Id, string TimeUtc, string User, string Action, string Detail, string Ip);

public class Store
{
    private readonly string _connStr;

    public Store(string dbFile)
    {
        _connStr = new SqliteConnectionStringBuilder { DataSource = dbFile }.ToString();
        Init();
    }

    private SqliteConnection Open()
    {
        var conn = new SqliteConnection(_connStr);
        conn.Open();
        return conn;
    }

    private void Init()
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS admin_user (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                username TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS saved_filter (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                filter_json TEXT NOT NULL,
                site TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time_utc TEXT NOT NULL,
                user TEXT NOT NULL,
                action TEXT NOT NULL,
                detail TEXT NOT NULL,
                ip TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log(time_utc);
            """;
        cmd.ExecuteNonQuery();
    }

    public AdminUser? GetAdmin()
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT username, password_hash FROM admin_user WHERE id = 1";
        using var r = cmd.ExecuteReader();
        return r.Read() ? new AdminUser(r.GetString(0), r.GetString(1)) : null;
    }

    public void SetAdmin(string username, string passwordHash)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO admin_user (id, username, password_hash, updated_at) VALUES (1, $u, $h, $t)
            ON CONFLICT(id) DO UPDATE SET username = excluded.username, password_hash = excluded.password_hash, updated_at = excluded.updated_at
            """;
        cmd.Parameters.AddWithValue("$u", username);
        cmd.Parameters.AddWithValue("$h", passwordHash);
        cmd.Parameters.AddWithValue("$t", DateTime.UtcNow.ToString("O"));
        cmd.ExecuteNonQuery();
    }

    public List<SavedFilter> ListSavedFilters()
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, name, filter_json, site, created_at FROM saved_filter ORDER BY id DESC";
        var list = new List<SavedFilter>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(new SavedFilter(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4)));
        return list;
    }

    public long AddSavedFilter(string name, string filterJson, string site)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO saved_filter (name, filter_json, site, created_at) VALUES ($n, $f, $s, $t); SELECT last_insert_rowid();";
        cmd.Parameters.AddWithValue("$n", name);
        cmd.Parameters.AddWithValue("$f", filterJson);
        cmd.Parameters.AddWithValue("$s", site);
        cmd.Parameters.AddWithValue("$t", DateTime.UtcNow.ToString("O"));
        return (long)cmd.ExecuteScalar()!;
    }

    public bool DeleteSavedFilter(long id)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM saved_filter WHERE id = $id";
        cmd.Parameters.AddWithValue("$id", id);
        return cmd.ExecuteNonQuery() > 0;
    }

    public void AddAudit(string user, string action, string detail, string ip)
    {
        try
        {
            using var conn = Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "INSERT INTO audit_log (time_utc, user, action, detail, ip) VALUES ($t, $u, $a, $d, $ip)";
            cmd.Parameters.AddWithValue("$t", DateTime.UtcNow.ToString("O"));
            cmd.Parameters.AddWithValue("$u", user);
            cmd.Parameters.AddWithValue("$a", action);
            cmd.Parameters.AddWithValue("$d", detail);
            cmd.Parameters.AddWithValue("$ip", ip);
            cmd.ExecuteNonQuery();
        }
        catch
        {
            // 审计失败不影响主流程
        }
    }

    public List<AuditEntry> ListAudit(int limit)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, time_utc, user, action, detail, ip FROM audit_log ORDER BY id DESC LIMIT $l";
        cmd.Parameters.AddWithValue("$l", Math.Clamp(limit, 1, 500));
        var list = new List<AuditEntry>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new AuditEntry(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5)));
        return list;
    }
}
