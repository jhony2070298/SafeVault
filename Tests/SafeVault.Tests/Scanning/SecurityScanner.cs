using System.Text.RegularExpressions;

namespace SafeVault.Tests.Scanning;

public sealed record Finding(string Rule, string File, int Line, string Code)
{
    public override string ToString() => $"[{Rule}] {File}:{Line}  {Code}";
}

/// <summary>
/// Escáner estático ligero (análisis por líneas) para detectar en el código fuente:
///  - SQL-01: SQL construido concatenando cadenas ("..." + x).
///  - SQL-02: SQL construido con interpolación ($"...{x}...") de algo que no sea una constante.
///  - SQL-03: SQL construido con string.Format / string.Concat / CommandText +=.
///  - XSS-01: HTML generado por interpolación con un valor sin codificar.
///  - XSS-02: HTML generado concatenando un valor sin codificar.
///  - XSS-03: sumideros peligrosos (Html.Raw, innerHTML, document.write, eval...).
///  - XSS-04: páginas .html sin Content-Security-Policy o con scripts/manejadores en línea.
/// No sustituye a herramientas como CodeQL/Semgrep, pero corre en cada "dotnet test".
/// </summary>
public static partial class SecurityScanner
{
    [GeneratedRegex(@"\b(SELECT\b[\s\S]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|WHERE\s+\w+\s*(=|LIKE|IN)\b)", RegexOptions.IgnoreCase)]
    private static partial Regex SqlRegex();

    [GeneratedRegex(@"<\s*/?\s*[a-zA-Z][a-zA-Z0-9]*[\s>/]")]
    private static partial Regex HtmlTagRegex();

    // Literal interpolado (regular, sin verbatim) con su contenido.
    [GeneratedRegex(@"\$""((?:[^""\\]|\\.)*)""")]
    private static partial Regex InterpolatedLiteralRegex();

    // Literal normal o interpolado.
    [GeneratedRegex(@"\$?""((?:[^""\\]|\\.)*)""")]
    private static partial Regex AnyLiteralRegex();

    // Hueco de interpolación (ignora {{ }} escapados).
    [GeneratedRegex(@"(?<!\{)\{(?!\{)([^{}]+)\}")]
    private static partial Regex HoleRegex();

    [GeneratedRegex(@"\bconst\s+string\s+(\w+)")]
    private static partial Regex ConstDeclarationRegex();

    [GeneratedRegex(@"(?:""\s*\+\s*(?!\$?"")[\w(])|(?:[\w)\]]\s*\+\s*\$?"")")]
    private static partial Regex ConcatWithNonLiteralRegex();

    [GeneratedRegex(@"\b(string|String)\.(Format|Concat)\s*\(|CommandText\s*\+=")]
    private static partial Regex FormatOrAppendRegex();

    [GeneratedRegex(@"Html\.Raw\s*\(|\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|\beval\s*\(|MarkupString\s*\(|insertAdjacentHTML\s*\(")]
    private static partial Regex DangerousSinkRegex();

    [GeneratedRegex(@"<script(?![^>]*\bsrc=)[^>]*>|\son[a-z]+\s*=|javascript\s*:", RegexOptions.IgnoreCase)]
    private static partial Regex InlineScriptRegex();

    private const string EncoderCall = "InputValidator.EncodeForHtml(";

    public static IReadOnlyList<Finding> ScanCSharp(string code, string fileName = "<code>")
    {
        var findings = new List<Finding>();
        var constants = ConstDeclarationRegex().Matches(code).Select(m => m.Groups[1].Value).ToHashSet();
        var lines = code.Split('\n');

        for (var i = 0; i < lines.Length; i++)
        {
            var raw = lines[i].TrimEnd('\r');
            var line = raw.Trim();
            if (line.StartsWith("//") || line.StartsWith("*") || line.StartsWith("/*")) continue;

            void Add(string rule) => findings.Add(new Finding(rule, fileName, i + 1, line));

            var literals = AnyLiteralRegex().Matches(line).Select(m => m.Groups[1].Value).ToList();
            var hasSql = literals.Any(l => SqlRegex().IsMatch(l));
            var hasHtml = literals.Any(l => HtmlTagRegex().IsMatch(l));

            // --- SQL ---
            if (hasSql)
            {
                if (ConcatWithNonLiteralRegex().IsMatch(line)) Add("SQL-01");
                foreach (Match lit in InterpolatedLiteralRegex().Matches(line))
                {
                    if (!SqlRegex().IsMatch(lit.Groups[1].Value)) continue;
                    if (Holes(lit.Groups[1].Value).Any(h => !constants.Contains(h))) { Add("SQL-02"); break; }
                }
                if (FormatOrAppendRegex().IsMatch(line)) Add("SQL-03");
            }
            else if (line.Contains("CommandText") && line.Contains("+=")) Add("SQL-03");

            // --- XSS ---
            if (hasHtml)
            {
                foreach (Match lit in InterpolatedLiteralRegex().Matches(line))
                {
                    if (!HtmlTagRegex().IsMatch(lit.Groups[1].Value)) continue;
                    if (Holes(lit.Groups[1].Value).Any(h => !IsSafeHtmlHole(h, constants))) { Add("XSS-01"); break; }
                }
                if (HtmlConcatenatesUnencodedValue(line)) Add("XSS-02");
            }
            if (DangerousSinkRegex().IsMatch(line)) Add("XSS-03");
        }
        return findings;
    }

    public static IReadOnlyList<Finding> ScanHtml(string html, string fileName = "<html>")
    {
        var findings = new List<Finding>();
        if (!html.Contains("Content-Security-Policy", StringComparison.OrdinalIgnoreCase))
            findings.Add(new Finding("XSS-04", fileName, 1, "falta Content-Security-Policy"));

        var lines = html.Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (line.StartsWith("<!--") || line.StartsWith("-") ) continue;
            if (InlineScriptRegex().IsMatch(line) || DangerousSinkRegex().IsMatch(line))
                findings.Add(new Finding("XSS-04", fileName, i + 1, line));
        }
        return findings;
    }

    private static IEnumerable<string> Holes(string literalContent) =>
        HoleRegex().Matches(literalContent).Select(m => m.Groups[1].Value.Trim());

    /// <summary>Un hueco en HTML es seguro si pasa por el codificador, es una constante o un valor ya codificado (*Html).</summary>
    private static bool IsSafeHtmlHole(string hole, HashSet<string> constants)
    {
        var expr = hole.Split(':')[0].Trim(); // quita formato {x:N}
        if (hole.StartsWith(EncoderCall, StringComparison.Ordinal)) return true;
        if (constants.Contains(expr) || constants.Contains(expr.Split('.').Last())) return true;
        return Regex.IsMatch(expr, @"^\w+Html$"); // convención: marcado ya codificado
    }

    private static bool HtmlConcatenatesUnencodedValue(string line)
    {
        // Se enmascaran los literales (misma longitud) y se parte por '+': cada operando
        // que no sea un literal debe pasar por el codificador o ser un valor *Html ya codificado.
        var masked = AnyLiteralRegex().Replace(line, m => new string('L', m.Length));
        if (!masked.Contains('+')) return false;

        var pos = 0;
        foreach (var maskedPart in masked.Split('+'))
        {
            var originalPart = line.Substring(pos, maskedPart.Length);
            pos += maskedPart.Length + 1;

            // Descarta "var x =", "x =>", "return" delante del primer operando.
            var operand = maskedPart;
            var eq = operand.LastIndexOf('=');
            if (eq >= 0) operand = operand[(eq + 1)..];
            operand = Regex.Replace(operand, @"^\s*>?\s*(return\b)?", "").Trim(' ', '(', ')', ';', ',');
            if (operand.Length == 0 || operand.All(c => c == 'L')) continue;               // literal
            if (originalPart.Contains(EncoderCall, StringComparison.Ordinal)) continue;     // codificado
            if (Regex.IsMatch(operand, @"^\w+Html$")) continue;                             // ya codificado
            return true;
        }
        return false;
    }

    /// <summary>Raíz del repositorio (carpeta que contiene SafeVault.slnx).</summary>
    public static string FindRepositoryRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SafeVault.slnx"))) dir = dir.Parent;
        return dir?.FullName ?? throw new DirectoryNotFoundException("No se encontró SafeVault.slnx");
    }
}
