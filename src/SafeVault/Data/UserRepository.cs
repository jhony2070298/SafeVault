using System.Data;
using System.Data.Common;
using SafeVault.Security;

namespace SafeVault.Data;

public sealed record User(int UserId, string Username, string Email, string Role = Roles.User);

/// <summary>Datos de autenticación de un usuario. Nunca se exponen fuera de la capa de autenticación.</summary>
public sealed record UserCredentials(User User, string PasswordHash, int FailedLoginAttempts, DateTime? LockoutEndUtc);

/// <summary>
/// Acceso a datos de usuarios. TODAS las consultas son parametrizadas:
/// los datos del usuario viajan como parámetros y el motor nunca los
/// interpreta como SQL, por lo que no pueden alterar la estructura de la consulta.
/// Funciona con cualquier proveedor ADO.NET (MySqlConnector, SqlClient, SQLite...).
/// </summary>
public sealed class UserRepository(Func<DbConnection> connectionFactory)
{
    private const int MaxSearchResults = 50;
    private const string UserColumns = "UserID, Username, Email, Role";

    // Las consultas son constantes: no existe ninguna concatenación de datos de usuario.
    private const string InsertSql =
        "INSERT INTO Users (Username, Email, PasswordHash, Role) VALUES (@Username, @Email, @PasswordHash, @Role)";
    private const string SelectByIdSql = $"SELECT {UserColumns} FROM Users WHERE UserID = @UserId";
    private const string SelectByUsernameSql = $"SELECT {UserColumns} FROM Users WHERE Username = @Username";
    private const string SelectByEmailSql = $"SELECT {UserColumns} FROM Users WHERE Email = @Email";
    private const string SelectByCredentialsSql =
        $"SELECT {UserColumns} FROM Users WHERE Username = @Username AND Email = @Email";
    private const string SelectAllSql = $"SELECT {UserColumns} FROM Users ORDER BY Username";
    private const string SearchSql =
        $"SELECT {UserColumns} FROM Users WHERE Username LIKE @Pattern ESCAPE '!' ORDER BY Username LIMIT @Limit";
    private const string CountSql = "SELECT COUNT(*) FROM Users";
    private const string SelectCredentialsSql =
        $"SELECT {UserColumns}, PasswordHash, FailedLoginAttempts, LockoutEndUtc FROM Users WHERE Username = @Username";
    private const string UpdateLoginStateSql =
        "UPDATE Users SET FailedLoginAttempts = @Failed, LockoutEndUtc = @LockoutEnd WHERE UserID = @UserId";
    // [SV-04] Incremento atómico en la BD. LockoutEndUtc se asigna ANTES que el contador
    // porque MySQL evalúa las asignaciones de un UPDATE de izquierda a derecha.
    private const string RegisterFailedLoginSql = """
        UPDATE Users SET
            LockoutEndUtc = CASE WHEN FailedLoginAttempts + 1 >= @Max THEN @LockoutEnd ELSE LockoutEndUtc END,
            FailedLoginAttempts = CASE WHEN FailedLoginAttempts + 1 >= @Max THEN 0 ELSE FailedLoginAttempts + 1 END
        WHERE UserID = @UserId
        """;
    private const string UpdatePasswordHashSql = "UPDATE Users SET PasswordHash = @PasswordHash WHERE UserID = @UserId";
    private const string UpdateRoleSql = "UPDATE Users SET Role = @Role WHERE UserID = @UserId";

    /// <summary>
    /// Inserta un usuario validando antes las entradas. La contraseña llega YA convertida
    /// en hash (ver <see cref="PasswordHasher"/>): el repositorio nunca ve contraseñas en claro.
    /// </summary>
    public bool TryAddUser(string? username, string? email, string passwordHash, string role, out IReadOnlyList<string> errors)
    {
        var u = InputValidator.ValidateUsername(username);
        var e = InputValidator.ValidateEmail(email);
        errors = [.. u.Errors, .. e.Errors];
        if (!Roles.IsValid(role)) errors = [.. errors, "Rol no válido."];
        if (string.IsNullOrEmpty(passwordHash)) errors = [.. errors, "Falta el hash de la contraseña."];
        if (errors.Count > 0) return false;

        using var conn = Open();
        using var cmd = Command(conn, InsertSql);
        AddParameter(cmd, "@Username", u.Value!, DbType.String, InputValidator.UsernameMaxLength);
        AddParameter(cmd, "@Email", e.Value!, DbType.String, InputValidator.EmailMaxLength);
        AddParameter(cmd, "@PasswordHash", passwordHash, DbType.String);
        AddParameter(cmd, "@Role", role, DbType.String);
        try
        {
            cmd.ExecuteNonQuery();
            return true;
        }
        catch (DbException)
        {
            // No se filtran detalles internos de la BD al usuario.
            errors = ["No se pudo registrar el usuario (¿nombre o email ya en uso?)."];
            return false;
        }
    }

    /// <summary>
    /// Inserción SIN validación previa. Existe sólo para demostrar en las pruebas que,
    /// aunque un payload malicioso llegue a la BD, la consulta parametrizada lo guarda
    /// como texto literal y no lo ejecuta.
    /// </summary>
    internal void AddUserUnvalidated(string username, string email, string passwordHash = "!", string role = Roles.User)
    {
        using var conn = Open();
        using var cmd = Command(conn, InsertSql);
        AddParameter(cmd, "@Username", username, DbType.String);
        AddParameter(cmd, "@Email", email, DbType.String);
        AddParameter(cmd, "@PasswordHash", passwordHash, DbType.String);
        AddParameter(cmd, "@Role", role, DbType.String);
        cmd.ExecuteNonQuery();
    }

    public User? GetUserById(int userId)
    {
        using var conn = Open();
        using var cmd = Command(conn, SelectByIdSql);
        AddParameter(cmd, "@UserId", userId, DbType.Int32);
        return ReadUsers(cmd).FirstOrDefault();
    }

    public User? GetUserByUsername(string? username)
    {
        if (string.IsNullOrEmpty(username)) return null;
        using var conn = Open();
        using var cmd = Command(conn, SelectByUsernameSql);
        AddParameter(cmd, "@Username", username, DbType.String);
        return ReadUsers(cmd).FirstOrDefault();
    }

    public User? GetUserByEmail(string? email)
    {
        if (string.IsNullOrEmpty(email)) return null;
        using var conn = Open();
        using var cmd = Command(conn, SelectByEmailSql);
        AddParameter(cmd, "@Email", email.Trim().ToLowerInvariant(), DbType.String);
        return ReadUsers(cmd).FirstOrDefault();
    }

    /// <summary>
    /// Búsqueda exacta por usuario + email. Un payload como <c>' OR '1'='1</c> no puede
    /// saltársela. (El inicio de sesión real con contraseña está en AuthService.)
    /// </summary>
    public User? FindByCredentials(string? username, string? email)
    {
        if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(email)) return null;
        using var conn = Open();
        using var cmd = Command(conn, SelectByCredentialsSql);
        AddParameter(cmd, "@Username", username, DbType.String);
        AddParameter(cmd, "@Email", email, DbType.String);
        return ReadUsers(cmd).FirstOrDefault();
    }

    public IReadOnlyList<User> GetAllUsers()
    {
        using var conn = Open();
        using var cmd = Command(conn, SelectAllSql);
        return ReadUsers(cmd);
    }

    /// <summary>
    /// Búsqueda por prefijo. Además de parametrizar, se escapan los comodines de LIKE
    /// (% y _) para que el usuario no pueda volcar toda la tabla con "%".
    /// </summary>
    public IReadOnlyList<User> SearchUsers(string? term)
    {
        var validated = InputValidator.ValidateSearchTerm(term);
        if (!validated.IsValid || validated.Value!.Length == 0) return [];

        using var conn = Open();
        using var cmd = Command(conn, SearchSql);
        AddParameter(cmd, "@Pattern", EscapeLike(validated.Value) + "%", DbType.String);
        AddParameter(cmd, "@Limit", MaxSearchResults, DbType.Int32);
        return ReadUsers(cmd);
    }

    public int CountUsers()
    {
        using var conn = Open();
        using var cmd = Command(conn, CountSql);
        return Convert.ToInt32(cmd.ExecuteScalar());
    }

    // ---------- Autenticación ----------

    public UserCredentials? GetCredentials(string username)
    {
        using var conn = Open();
        using var cmd = Command(conn, SelectCredentialsSql);
        AddParameter(cmd, "@Username", username, DbType.String);
        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) return null;
        DateTime? lockout = reader.IsDBNull(6) ? null : DateTime.SpecifyKind(reader.GetDateTime(6), DateTimeKind.Utc);
        return new UserCredentials(ReadUser(reader), reader.GetString(4), reader.GetInt32(5), lockout);
    }

    public void UpdateLoginState(int userId, int failedAttempts, DateTime? lockoutEndUtc)
    {
        using var conn = Open();
        using var cmd = Command(conn, UpdateLoginStateSql);
        AddParameter(cmd, "@Failed", failedAttempts, DbType.Int32);
        AddParameter(cmd, "@LockoutEnd", lockoutEndUtc is null ? DBNull.Value : lockoutEndUtc.Value, DbType.DateTime);
        AddParameter(cmd, "@UserId", userId, DbType.Int32);
        cmd.ExecuteNonQuery();
    }

    /// <summary>
    /// Registra un intento fallido de forma atómica; al llegar a <paramref name="maxAttempts"/>
    /// bloquea la cuenta hasta <paramref name="lockoutEndUtc"/>. [SV-04] Antes el contador se
    /// leía, se incrementaba en C# y se escribía: peticiones concurrentes leían el mismo valor
    /// y el bloqueo nunca llegaba a activarse.
    /// </summary>
    public void RegisterFailedLogin(int userId, int maxAttempts, DateTime lockoutEndUtc)
    {
        using var conn = Open();
        using var cmd = Command(conn, RegisterFailedLoginSql);
        AddParameter(cmd, "@Max", maxAttempts, DbType.Int32);
        AddParameter(cmd, "@LockoutEnd", lockoutEndUtc, DbType.DateTime);
        AddParameter(cmd, "@UserId", userId, DbType.Int32);
        cmd.ExecuteNonQuery();
    }

    public void UpdatePasswordHash(int userId, string passwordHash)
    {
        using var conn = Open();
        using var cmd = Command(conn, UpdatePasswordHashSql);
        AddParameter(cmd, "@PasswordHash", passwordHash, DbType.String);
        AddParameter(cmd, "@UserId", userId, DbType.Int32);
        cmd.ExecuteNonQuery();
    }

    // ---------- Autorización ----------

    public bool UpdateRole(int userId, string role)
    {
        if (!Roles.IsValid(role)) throw new ArgumentException("Rol no válido.", nameof(role));
        using var conn = Open();
        using var cmd = Command(conn, UpdateRoleSql);
        AddParameter(cmd, "@Role", role, DbType.String);
        AddParameter(cmd, "@UserId", userId, DbType.Int32);
        return cmd.ExecuteNonQuery() == 1;
    }

    internal static string EscapeLike(string value) =>
        value.Replace("!", "!!").Replace("%", "!%").Replace("_", "!_");

    private DbConnection Open()
    {
        var conn = connectionFactory();
        if (conn.State != ConnectionState.Open) conn.Open();
        return conn;
    }

    private static DbCommand Command(DbConnection conn, string sql)
    {
        var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.CommandType = CommandType.Text;
        return cmd;
    }

    private static void AddParameter(DbCommand cmd, string name, object value, DbType type, int? size = null)
    {
        var p = cmd.CreateParameter();
        p.ParameterName = name;
        p.DbType = type;
        p.Value = value;
        if (size is not null) p.Size = size.Value;
        cmd.Parameters.Add(p);
    }

    private static User ReadUser(DbDataReader reader) =>
        new(reader.GetInt32(0), reader.GetString(1), reader.GetString(2), reader.GetString(3));

    private static List<User> ReadUsers(DbCommand cmd)
    {
        var users = new List<User>();
        using var reader = cmd.ExecuteReader();
        while (reader.Read()) users.Add(ReadUser(reader));
        return users;
    }
}
