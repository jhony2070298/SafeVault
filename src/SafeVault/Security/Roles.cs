namespace SafeVault.Security;

/// <summary>Roles de SafeVault. Se guardan en la BD y viajan como claims de rol.</summary>
public static class Roles
{
    public const string Admin = "admin";
    public const string User = "user";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal) { Admin, User };

    public static bool IsValid(string? role) => role is not null && All.Contains(role);
}
