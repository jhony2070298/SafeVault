using System.Security.Claims;
using SafeVault.Data;
using SafeVault.Security;

namespace SafeVault.Auth;

public sealed record AuthOptions(
    int WorkFactor = PasswordHasher.DefaultWorkFactor,
    int MaxFailedAttempts = 5,
    TimeSpan? LockoutDuration = null)
{
    public TimeSpan Lockout => LockoutDuration ?? TimeSpan.FromMinutes(15);
}

public enum LoginStatus { Success, InvalidCredentials, LockedOut }

public sealed record LoginResult(LoginStatus Status, ClaimsPrincipal? Principal)
{
    /// <summary>Mensaje único para cualquier fallo: no revela si el usuario existe.</summary>
    public const string GenericError = "Usuario o contraseña incorrectos.";

    public bool Succeeded => Status == LoginStatus.Success;
}

public sealed record RegisterResult(bool Succeeded, IReadOnlyList<string> Errors);

/// <summary>
/// Autenticación de SafeVault: registro con contraseña en hash bcrypt e inicio de sesión
/// con protección contra enumeración de usuarios y fuerza bruta.
/// </summary>
public sealed class AuthService
{
    public const string AuthenticationType = "SafeVault";

    private readonly UserRepository _repository;
    private readonly PasswordHasher _hasher;
    private readonly AuthOptions _options;
    private readonly TimeProvider _time;
    private readonly string _dummyHash;

    public AuthService(UserRepository repository, AuthOptions? options = null, TimeProvider? timeProvider = null)
    {
        _repository = repository;
        _options = options ?? new AuthOptions();
        _hasher = new PasswordHasher(_options.WorkFactor);
        _time = timeProvider ?? TimeProvider.System;
        // Hash ficticio: si el usuario no existe se verifica contra él igualmente, para que
        // el tiempo de respuesta no delate qué nombres de usuario existen.
        _dummyHash = _hasher.Hash(Guid.NewGuid().ToString("N") + "Aa1!");
    }

    /// <summary>
    /// Registro público. SIEMPRE asigna el rol "user": nadie puede auto-asignarse "admin".
    /// Los administradores se crean desde el panel de administración (ver AdminPanel).
    /// </summary>
    public RegisterResult Register(string? username, string? email, string? password) =>
        RegisterWithRole(username, email, password, Roles.User);

    internal RegisterResult RegisterWithRole(string? username, string? email, string? password, string role)
    {
        var policy = PasswordPolicy.Validate(password, InputValidator.Sanitize(username));
        if (!policy.IsValid)
        {
            // Se informan también los errores de usuario/email para una sola ronda de corrección.
            var extra = InputValidator.ValidateUsername(username).Errors
                .Concat(InputValidator.ValidateEmail(email).Errors);
            return new RegisterResult(false, [.. extra, .. policy.Errors]);
        }

        var ok = _repository.TryAddUser(username, email, _hasher.Hash(password!), role, out var errors);
        return new RegisterResult(ok, errors);
    }

    public LoginResult Login(string? username, string? password)
    {
        var validated = InputValidator.ValidateUsername(username);
        // [SV-03] Contraseñas absurdamente largas no se procesan (nunca pudieron registrarse).
        if (password is { Length: > PasswordPolicy.MaxLength * 4 }) password = null;
        var credentials = validated.IsValid && !string.IsNullOrEmpty(password)
            ? _repository.GetCredentials(validated.Value!)
            : null;

        if (credentials is null)
        {
            _hasher.Verify(password ?? string.Empty, _dummyHash); // igualar tiempos
            return Fail(LoginStatus.InvalidCredentials);
        }

        var now = _time.GetUtcNow().UtcDateTime;
        if (credentials.LockoutEndUtc is { } lockoutEnd && lockoutEnd > now)
        {
            _hasher.Verify(password, _dummyHash); // igualar tiempos también con la cuenta bloqueada
            return Fail(LoginStatus.LockedOut);
        }

        if (!_hasher.Verify(password, credentials.PasswordHash))
        {
            // [SV-04] Incremento atómico en la BD (antes: leer-incrementar-escribir en C#).
            _repository.RegisterFailedLogin(credentials.User.UserId, _options.MaxFailedAttempts, now + _options.Lockout);
            return Fail(LoginStatus.InvalidCredentials);
        }

        // Éxito: se reinicia el contador y, si el factor de trabajo cambió, se actualiza el hash.
        _repository.UpdateLoginState(credentials.User.UserId, 0, null);
        if (_hasher.NeedsRehash(credentials.PasswordHash))
            _repository.UpdatePasswordHash(credentials.User.UserId, _hasher.Hash(password!));

        return new LoginResult(LoginStatus.Success, CreatePrincipal(credentials.User));
    }

    private static LoginResult Fail(LoginStatus status) => new(status, null);

    /// <summary>Identidad autenticada con el rol leído de la BD (nunca de la petición del usuario).</summary>
    public static ClaimsPrincipal CreatePrincipal(User user)
    {
        var identity = new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, user.UserId.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            new Claim(ClaimTypes.Name, user.Username),
            new Claim(ClaimTypes.Email, user.Email),
            new Claim(ClaimTypes.Role, user.Role),
        ], AuthenticationType, ClaimTypes.Name, ClaimTypes.Role);
        return new ClaimsPrincipal(identity);
    }
}
