using System.Security.Claims;
using SafeVault.Security;

namespace SafeVault.Auth;

/// <summary>Resultado de autorizar una petición (equivalente a 200 / 401 / 403).</summary>
public enum AccessDecision
{
    Allowed = 200,
    Unauthenticated = 401,
    Forbidden = 403,
}

/// <summary>
/// Autorización basada en roles (RBAC) para las rutas de SafeVault.
/// - Denegación por defecto: una ruta no registrada no es accesible para nadie.
/// - Gana la regla del prefijo más largo: "/admin" protege también "/admin/users".
/// - La ruta se normaliza antes de comparar para evitar evasiones como "/ADMIN",
///   "//admin", "/public/../admin" o "/%61dmin".
/// </summary>
public sealed class AccessControl
{
    /// <summary>Marca de ruta pública (no requiere sesión).</summary>
    public static readonly string[] Anonymous = [];

    private readonly Dictionary<string, string[]> _rules = new(StringComparer.Ordinal);

    /// <summary>Reglas por defecto de SafeVault.</summary>
    public static AccessControl CreateDefault() => new AccessControl()
        .Allow("/", Anonymous)
        .Allow("/login", Anonymous)
        .Allow("/register", Anonymous)
        .Allow("/submit", Anonymous)
        .Allow("/profile", Roles.User, Roles.Admin)
        .Allow("/vault", Roles.User, Roles.Admin)
        .Allow("/admin", Roles.Admin);

    /// <param name="roles">Roles permitidos; vacío = ruta pública.</param>
    public AccessControl Allow(string route, params string[] roles)
    {
        var normalized = NormalizePath(route) ?? throw new ArgumentException("Ruta no válida.", nameof(route));
        if (roles.Any(r => !Roles.IsValid(r))) throw new ArgumentException("Rol no válido.", nameof(roles));
        _rules[normalized] = roles;
        return this;
    }

    public AccessDecision Authorize(ClaimsPrincipal? user, string? path)
    {
        var normalized = NormalizePath(path);
        var rule = normalized is null ? null : FindRule(normalized);
        if (rule is null) return IsAuthenticated(user) ? AccessDecision.Forbidden : AccessDecision.Unauthenticated;

        if (rule.Length == 0) return AccessDecision.Allowed;                   // pública
        var identity = GetSafeVaultIdentity(user);
        if (identity is null) return AccessDecision.Unauthenticated;          // 401
        return rule.Any(role => HasRole(identity, role)) ? AccessDecision.Allowed : AccessDecision.Forbidden; // 403
    }

    public static bool IsAuthenticated(ClaimsPrincipal? user) => GetSafeVaultIdentity(user) is not null;

    /// <summary>
    /// Devuelve la ÚNICA identidad autenticada emitida por SafeVault, o null.
    /// [SV-01] ClaimsPrincipal.IsInRole/FindFirst recorren TODAS las identidades del
    /// principal, incluidas las no autenticadas o añadidas por otros componentes. Antes
    /// bastaba con añadir una identidad con el claim de rol "admin" para entrar en /admin.
    /// Ahora roles e id se leen sólo de la identidad de SafeVault.
    /// </summary>
    public static ClaimsIdentity? GetSafeVaultIdentity(ClaimsPrincipal? user)
    {
        if (user is null) return null;
        var matches = user.Identities
            .Where(i => i is { IsAuthenticated: true, AuthenticationType: AuthService.AuthenticationType })
            .Take(2).ToList();
        return matches.Count == 1 ? matches[0] : null; // dos identidades "SafeVault" = sospechoso
    }

    public static bool HasRole(ClaimsIdentity identity, string role) =>
        identity.HasClaim(c => c.Type == identity.RoleClaimType && string.Equals(c.Value, role, StringComparison.Ordinal));

    private string[]? FindRule(string path)
    {
        // Busca la regla del prefijo más largo, recortando por segmentos: /admin/users -> /admin -> /
        var candidate = path;
        while (true)
        {
            if (_rules.TryGetValue(candidate, out var roles))
            {
                // La raíz "/" sólo cubre exactamente "/", no todo el sitio.
                if (candidate == "/" && path != "/") return null;
                return roles;
            }
            if (candidate == "/") return null;
            var cut = candidate.LastIndexOf('/');
            candidate = cut <= 0 ? "/" : candidate[..cut];
        }
    }

    /// <summary>
    /// Normaliza una ruta: decodifica %XX (una vez), quita query/fragmento, unifica
    /// separadores, resuelve "." y "..", pasa a minúsculas. Devuelve null si es inválida.
    /// </summary>
    internal static string? NormalizePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var p = path;
        var q = p.IndexOfAny(['?', '#']);
        if (q >= 0) p = p[..q];

        try { p = Uri.UnescapeDataString(p); }
        catch (UriFormatException) { return null; }

        if (p.Any(char.IsControl) || p.Contains('%')) return null; // doble codificación o bytes de control
        p = p.Replace('\\', '/');
        if (!p.StartsWith('/')) return null;

        var segments = new Stack<string>();
        foreach (var segment in p.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (segment == ".") continue;
            if (segment == "..")
            {
                if (segments.Count > 0) segments.Pop();
                continue;
            }
            segments.Push(segment.Trim().ToLowerInvariant());
        }
        return "/" + string.Join('/', segments.Reverse());
    }
}
