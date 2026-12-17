using System.Text;
using System.Text.RegularExpressions;

namespace SafeVault.Security;

/// <summary>
/// Hash de contraseñas con bcrypt (BCrypt.Net-Next). bcrypt incluye una sal aleatoria
/// por contraseña dentro del propio hash y es deliberadamente lento (factor de trabajo),
/// lo que encarece los ataques de fuerza bruta y hace inútiles las tablas arcoíris.
/// </summary>
public sealed partial class PasswordHasher
{
    // Formato bcrypt: $2a$/$2b$/$2y$, factor de 2 dígitos y 53 caracteres de sal+hash.
    [GeneratedRegex(@"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$", RegexOptions.CultureInvariant)]
    private static partial Regex BcryptHashRegex();

    public static bool IsWellFormedHash(string? hash) => hash is not null && BcryptHashRegex().IsMatch(hash);

    /// <summary>Factor recomendado (2^12 iteraciones, ~250 ms). Las pruebas usan uno menor por velocidad.</summary>
    public const int DefaultWorkFactor = 12;

    public PasswordHasher(int workFactor = DefaultWorkFactor)
    {
        if (workFactor is < 4 or > 31) throw new ArgumentOutOfRangeException(nameof(workFactor));
        WorkFactor = workFactor;
    }

    public int WorkFactor { get; }

    public string Hash(string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        return BCrypt.Net.BCrypt.HashPassword(password, WorkFactor);
    }

    /// <summary>Compara la contraseña con el hash (comparación en tiempo constante dentro de bcrypt).</summary>
    public bool Verify(string? password, string? hash)
    {
        // Un hash corrupto o que no sea bcrypt nunca autentica (y no se deja que la
        // librería lance excepciones con datos malformados).
        if (string.IsNullOrEmpty(password) || !IsWellFormedHash(hash)) return false;
        try
        {
            return BCrypt.Net.BCrypt.Verify(password, hash);
        }
        catch (Exception ex) when (ex is BCrypt.Net.SaltParseException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>True si el hash se creó con un factor de trabajo distinto del actual.</summary>
    public bool NeedsRehash(string hash)
    {
        if (!IsWellFormedHash(hash)) return true;
        try { return BCrypt.Net.BCrypt.PasswordNeedsRehash(hash, WorkFactor); }
        catch (Exception ex) when (ex is BCrypt.Net.SaltParseException or ArgumentException) { return true; }
    }
}

/// <summary>Política de contraseñas para el registro.</summary>
public static class PasswordPolicy
{
    public const int MinLength = 12;
    public const int MaxLength = 64;
    private const int BcryptMaxBytes = 72; // bcrypt ignora lo que pase de 72 bytes

    public static ValidationResult Validate(string? password, string? username = null)
    {
        if (string.IsNullOrEmpty(password)) return ValidationResult.Fail("La contraseña es obligatoria.");

        var errors = new List<string>();
        if (password.Length < MinLength || password.Length > MaxLength)
            errors.Add($"La contraseña debe tener entre {MinLength} y {MaxLength} caracteres.");
        if (Encoding.UTF8.GetByteCount(password) > BcryptMaxBytes)
            errors.Add("La contraseña es demasiado larga.");
        if (!password.Any(char.IsUpper)) errors.Add("La contraseña debe incluir una mayúscula.");
        if (!password.Any(char.IsLower)) errors.Add("La contraseña debe incluir una minúscula.");
        if (!password.Any(char.IsDigit)) errors.Add("La contraseña debe incluir un número.");
        if (password.All(char.IsLetterOrDigit)) errors.Add("La contraseña debe incluir un símbolo.");
        if (password.Any(char.IsControl)) errors.Add("La contraseña contiene caracteres no permitidos.");
        if (!string.IsNullOrEmpty(username) && password.Contains(username, StringComparison.OrdinalIgnoreCase))
            errors.Add("La contraseña no puede contener el nombre de usuario.");

        // La contraseña NO se sanea ni se transforma: se valida y se convierte en hash tal cual.
        return errors.Count == 0 ? ValidationResult.Ok(password) : ValidationResult.Fail([.. errors]);
    }
}
