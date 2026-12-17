using System.Globalization;
using System.Net;
using System.Net.Mail;
using System.Text;
using System.Text.RegularExpressions;

namespace SafeVault.Security;

/// <summary>Resultado de validar una entrada: valor saneado o lista de errores.</summary>
public sealed record ValidationResult(bool IsValid, string? Value, IReadOnlyList<string> Errors)
{
    public static ValidationResult Ok(string value) => new(true, value, []);
    public static ValidationResult Fail(params string[] errors) => new(false, null, errors);
}

/// <summary>
/// Validación y saneamiento de entradas de usuario para SafeVault.
/// Estrategia: lista blanca (sólo se acepta lo que se sabe que es válido),
/// no lista negra. La detección de patrones maliciosos es defensa en profundidad.
/// </summary>
public static partial class InputValidator
{
    public const int UsernameMinLength = 3;
    public const int UsernameMaxLength = 50;
    public const int EmailMaxLength = 100;

    // Lista blanca: letras ASCII, dígitos, punto, guion y guion bajo.
    [GeneratedRegex(@"^[A-Za-z0-9_.\-]+$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 250)]
    private static partial Regex UsernameRegex();

    // Formato de email conservador (sin comillas, comentarios ni IPs literales).
    [GeneratedRegex(@"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}$",
        RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 250)]
    private static partial Regex EmailRegex();

    // Patrones típicos de XSS (defensa en profundidad).
    [GeneratedRegex(@"<\s*/?\s*(script|iframe|object|embed|svg|img|link|style|meta|body|form|input|base)\b|javascript\s*:|vbscript\s*:|data\s*:\s*text/html|\bon[a-z]+\s*=|expression\s*\(",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 250)]
    private static partial Regex XssPatternRegex();

    // Patrones típicos de inyección SQL (defensa en profundidad; la protección real son los parámetros).
    [GeneratedRegex(@"('|""|`)\s*(or|and)\s+|--|/\*|\*/|;|\b(union\s+(all\s+)?select|drop\s+table|insert\s+into|delete\s+from|update\s+\w+\s+set|exec(ute)?\s|xp_\w+|sleep\s*\(|benchmark\s*\(|waitfor\s+delay)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 250)]
    private static partial Regex SqlInjectionPatternRegex();

    /// <summary>
    /// [SV-03] Longitud máxima de cualquier entrada en bruto. Se comprueba ANTES de
    /// normalizar o evaluar expresiones regulares: una entrada de megabytes se rechaza
    /// en O(1) en lugar de agotar el timeout de la regex (RegexMatchTimeoutException = error 500).
    /// </summary>
    public const int MaxRawInputLength = 256;

    public static bool IsTooLong(string? input) => input is not null && input.Length > MaxRawInputLength;

    /// <summary>
    /// Saneamiento básico: normaliza Unicode (NFKC, evita homoglifos de ancho completo
    /// como "＜script＞"), elimina caracteres de control / bytes nulos y recorta espacios.
    /// Las entradas más largas que <see cref="MaxRawInputLength"/> se truncan (sólo para
    /// mostrarlas; los validadores las rechazan antes).
    /// </summary>
    public static string Sanitize(string? input)
    {
        if (string.IsNullOrEmpty(input)) return string.Empty;
        if (IsTooLong(input)) input = input[..MaxRawInputLength];

        var normalized = input.Normalize(NormalizationForm.FormKC);
        var sb = new StringBuilder(normalized.Length);
        foreach (var c in normalized)
        {
            var category = char.GetUnicodeCategory(c);
            if (char.IsControl(c) || category == UnicodeCategory.Format) continue; // \0, \r, \n, zero-width...
            sb.Append(c);
        }
        return sb.ToString().Trim();
    }

    /// <summary>
    /// Valida el nombre de usuario y lo devuelve en forma canónica (minúsculas).
    /// [SV-02] Sin canonicalizar, "Alice" y "alice" eran cuentas distintas y un atacante
    /// podía registrar una variante para suplantar a otro usuario.
    /// </summary>
    public static ValidationResult ValidateUsername(string? input)
    {
        if (IsTooLong(input)) return ValidationResult.Fail("El nombre de usuario es demasiado largo.");
        var value = Sanitize(input);
        var errors = new List<string>();

        if (value.Length == 0) return ValidationResult.Fail("El nombre de usuario es obligatorio.");
        if (value.Length < UsernameMinLength || value.Length > UsernameMaxLength)
            errors.Add($"El nombre de usuario debe tener entre {UsernameMinLength} y {UsernameMaxLength} caracteres.");
        if (!UsernameRegex().IsMatch(value))
            errors.Add("El nombre de usuario sólo puede contener letras, números, '.', '-' y '_'.");
        if (ContainsXss(value) || ContainsSqlInjection(value))
            errors.Add("El nombre de usuario contiene contenido potencialmente malicioso.");

        return errors.Count == 0 ? ValidationResult.Ok(value.ToLowerInvariant()) : ValidationResult.Fail([.. errors]);
    }

    public static ValidationResult ValidateEmail(string? input)
    {
        if (IsTooLong(input)) return ValidationResult.Fail("El email es demasiado largo.");
        var value = Sanitize(input);
        var errors = new List<string>();

        if (value.Length == 0) return ValidationResult.Fail("El email es obligatorio.");
        if (value.Length > EmailMaxLength)
            return ValidationResult.Fail($"El email no puede superar {EmailMaxLength} caracteres.");

        var formatOk = SafeIsMatch(EmailRegex(), value)
                       && MailAddress.TryCreate(value, out var parsed)
                       && parsed.Address == value;
        if (!formatOk)
            errors.Add("El formato del email no es válido.");
        if (ContainsXss(value) || ContainsSqlInjection(value))
            errors.Add("El email contiene contenido potencialmente malicioso.");

        // Se guarda en minúsculas para que la restricción UNIQUE sea efectiva.
        return errors.Count == 0 ? ValidationResult.Ok(value.ToLowerInvariant()) : ValidationResult.Fail([.. errors]);
    }

    /// <summary>Valida un término de búsqueda libre (sin lista blanca estricta, pero acotado).</summary>
    public static ValidationResult ValidateSearchTerm(string? input, int maxLength = 50)
    {
        if (IsTooLong(input)) return ValidationResult.Fail($"La búsqueda no puede superar {maxLength} caracteres.");
        var value = Sanitize(input);
        if (value.Length > maxLength)
            return ValidationResult.Fail($"La búsqueda no puede superar {maxLength} caracteres.");
        if (ContainsXss(value))
            return ValidationResult.Fail("La búsqueda contiene contenido potencialmente malicioso.");
        return ValidationResult.Ok(value);
    }

    // [SV-03] "Fail closed": si la entrada es demasiado larga o la regex agota su tiempo,
    // se considera maliciosa en lugar de propagar una excepción.
    public static bool ContainsXss(string? input) =>
        !string.IsNullOrEmpty(input) && (IsTooLong(input) || SafeIsMatch(XssPatternRegex(), WebUtility.HtmlDecode(input), onTimeout: true));

    public static bool ContainsSqlInjection(string? input) =>
        !string.IsNullOrEmpty(input) && (IsTooLong(input) || SafeIsMatch(SqlInjectionPatternRegex(), input, onTimeout: true));

    private static bool SafeIsMatch(Regex regex, string input, bool onTimeout = false)
    {
        try { return regex.IsMatch(input); }
        catch (RegexMatchTimeoutException) { return onTimeout; }
    }

    /// <summary>
    /// Codificación de salida para contexto HTML. Es la defensa principal contra XSS:
    /// todo dato de usuario se codifica al renderizarse, aunque ya haya sido validado.
    /// </summary>
    public static string EncodeForHtml(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);
}
