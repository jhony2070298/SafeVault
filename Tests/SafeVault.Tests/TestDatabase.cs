using Microsoft.Data.Sqlite;
using SafeVault.Auth;
using SafeVault.Data;
using SafeVault.Security;

namespace SafeVault.Tests;

/// <summary>
/// Base de datos SQLite en memoria (compartida) para las pruebas. El repositorio sólo
/// depende de ADO.NET (DbConnection), así que en producción se usaría MySQL sin cambios.
/// </summary>
public sealed class TestDatabase : IDisposable
{
    /// <summary>Factor bcrypt mínimo: mantiene las pruebas rápidas. Producción usa 12.</summary>
    public const int TestWorkFactor = 4;

    /// <summary>Contraseña que cumple la política, para las pruebas.</summary>
    public const string ValidPassword = "S3guro!Vault#2026";

    private readonly string _connectionString;
    private readonly SqliteConnection _keepAlive; // mantiene viva la BD en memoria

    public TestDatabase()
    {
        _connectionString = $"Data Source=safevault-{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
        _keepAlive = new SqliteConnection(_connectionString);
        _keepAlive.Open();

        using var cmd = _keepAlive.CreateCommand();
        // Equivalente SQLite de database.sql
        cmd.CommandText = """
            CREATE TABLE Users (
                UserID              INTEGER PRIMARY KEY AUTOINCREMENT,
                Username            VARCHAR(100) NOT NULL UNIQUE,
                Email               VARCHAR(100) NOT NULL UNIQUE,
                PasswordHash        VARCHAR(255) NOT NULL,
                Role                VARCHAR(20)  NOT NULL DEFAULT 'user' CHECK (Role IN ('admin', 'user')),
                FailedLoginAttempts INTEGER      NOT NULL DEFAULT 0,
                LockoutEndUtc       DATETIME     NULL
            );
            """;
        cmd.ExecuteNonQuery();
        Repository = new UserRepository(() => new SqliteConnection(_connectionString));
    }

    public UserRepository Repository { get; }

    public AuthService CreateAuthService(TimeProvider? time = null, AuthOptions? options = null) =>
        new(Repository, options ?? new AuthOptions(WorkFactor: TestWorkFactor), time);

    /// <summary>Inserta un usuario de prueba con hash bcrypt real.</summary>
    public User AddUser(string username, string role = Roles.User, string password = ValidPassword)
    {
        var hash = new PasswordHasher(TestWorkFactor).Hash(password);
        if (!Repository.TryAddUser(username, $"{username}@safevault.com", hash, role, out var errors))
            throw new InvalidOperationException(string.Join("; ", errors));
        return Repository.GetUserByUsername(username)!;
    }

    public bool TableExists(string name) =>
        Convert.ToInt32(Scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = $p", name)) == 1;

    /// <summary>Lee una columna en bruto (sólo para verificar el almacenamiento en las pruebas).</summary>
    public object? Scalar(string sql, object? param = null)
    {
        using var cmd = _keepAlive.CreateCommand();
        cmd.CommandText = sql;
        if (param is not null) cmd.Parameters.AddWithValue("$p", param);
        return cmd.ExecuteScalar();
    }

    public void Dispose() => _keepAlive.Dispose();
}
