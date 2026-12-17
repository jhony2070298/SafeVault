using System.Globalization;
using System.Security.Claims;
using SafeVault.Auth;
using SafeVault.Data;
using SafeVault.Security;

namespace SafeVault.Admin;

/// <summary>Se lanza cuando falta sesión (401).</summary>
public sealed class AuthenticationRequiredException() : UnauthorizedAccessException("Se requiere iniciar sesión.");

/// <summary>Se lanza cuando la sesión no tiene el rol necesario (403).</summary>
public sealed class ForbiddenException() : UnauthorizedAccessException("No tiene permisos para esta acción.");

/// <summary>
/// Herramientas administrativas de SafeVault. Cada operación comprueba la autorización
/// por sí misma (no confía sólo en el control de rutas): defensa en profundidad.
/// Además, el rol se vuelve a leer de la BD, de modo que un admin degradado pierde
/// el acceso al instante aunque su sesión antigua aún diga "admin".
/// </summary>
public sealed class AdminPanel(UserRepository repository, AuthService authService)
{
    public IReadOnlyList<User> ListUsers(ClaimsPrincipal? caller)
    {
        EnsureAdmin(caller);
        return repository.GetAllUsers();
    }

    /// <summary>Única vía para crear administradores.</summary>
    public RegisterResult CreateUser(ClaimsPrincipal? caller, string? username, string? email, string? password, string role)
    {
        EnsureAdmin(caller);
        if (!Roles.IsValid(role)) return new RegisterResult(false, ["Rol no válido."]);
        return authService.RegisterWithRole(username, email, password, role);
    }

    public bool ChangeRole(ClaimsPrincipal? caller, string? username, string role)
    {
        var admin = EnsureAdmin(caller);
        if (!Roles.IsValid(role)) throw new ArgumentException("Rol no válido.", nameof(role));

        var target = repository.GetUserByUsername(InputValidator.ValidateUsername(username).Value);
        if (target is null) return false;
        // Evita que un admin se quite el rol a sí mismo y deje el sistema sin administradores.
        if (target.UserId == admin.UserId && role != Roles.Admin)
            throw new InvalidOperationException("Un administrador no puede quitarse su propio rol.");

        return repository.UpdateRole(target.UserId, role);
    }

    private User EnsureAdmin(ClaimsPrincipal? caller)
    {
        // [SV-01] Rol e id se leen SÓLO de la identidad de SafeVault, no de todo el principal.
        var identity = AccessControl.GetSafeVaultIdentity(caller) ?? throw new AuthenticationRequiredException();
        if (!AccessControl.HasRole(identity, Roles.Admin)) throw new ForbiddenException();

        // Re-verificación contra la fuente de verdad (BD).
        var idClaim = identity.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (!int.TryParse(idClaim, NumberStyles.None, CultureInfo.InvariantCulture, out var userId))
            throw new ForbiddenException();
        var current = repository.GetUserById(userId);
        if (current is null || current.Role != Roles.Admin) throw new ForbiddenException();
        return current;
    }
}
