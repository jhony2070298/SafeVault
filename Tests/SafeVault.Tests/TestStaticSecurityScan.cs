using SafeVault.Tests.Scanning;

namespace SafeVault.Tests;

/// <summary>
/// Actividad 3, paso 2: identificar consultas inseguras y salida HTML sin codificar.
/// 1) Se comprueba que el escáner DETECTA los patrones vulnerables típicos.
/// 2) Se comprueba que NO da falsos positivos con los patrones seguros de SafeVault.
/// 3) Se escanea todo el código de la aplicación: debe quedar sin hallazgos.
/// </summary>
[TestFixture]
public class TestStaticSecurityScan
{
    // ---------- 1) Código vulnerable: debe detectarse ----------

    [TestCase("var sql = \"SELECT * FROM Users WHERE Username = '\" + username + \"'\";", "SQL-01")]
    [TestCase("cmd.CommandText = \"DELETE FROM Users WHERE UserID = \" + id;", "SQL-01")]
    [TestCase("cmd.CommandText = $\"SELECT * FROM Users WHERE Email = '{email}'\";", "SQL-02")]
    [TestCase("var q = $\"UPDATE Users SET Role = '{role}' WHERE UserID = {id}\";", "SQL-02")]
    [TestCase("var q = string.Format(\"SELECT * FROM Users WHERE Username = '{0}'\", name);", "SQL-03")]
    [TestCase("cmd.CommandText += \" AND Role = 'admin'\";", "SQL-03")]
    [TestCase("return $\"<h2>{user.Username}</h2>\";", "XSS-01")]
    [TestCase("html = $\"<a href='{url}'>perfil</a>\";", "XSS-01")]
    [TestCase("return \"<p>\" + comment + \"</p>\";", "XSS-02")]
    [TestCase("var html = \"<li>\" + item.Name;", "XSS-02")]
    [TestCase("@Html.Raw(Model.Bio)", "XSS-03")]
    [TestCase("element.innerHTML = userInput;", "XSS-03")]
    [TestCase("document.write(location.hash);", "XSS-03")]
    public void Scanner_DetectsVulnerablePattern(string code, string expectedRule)
    {
        var findings = SecurityScanner.ScanCSharp(code);
        Assert.That(findings.Select(f => f.Rule), Does.Contain(expectedRule), string.Join("\n", findings));
    }

    [TestCase("<html><body><p>hola</p></body></html>")]
    [TestCase("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'\"><script>alert(1)</script>")]
    [TestCase("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'\"><button onclick=\"go()\">x</button>")]
    [TestCase("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'\"><a href=\"javascript:go()\">x</a>")]
    public void Scanner_DetectsUnsafeHtmlPage(string html) =>
        Assert.That(SecurityScanner.ScanHtml(html), Is.Not.Empty);

    // ---------- 2) Código seguro: no debe marcarse ----------

    [TestCase("private const string Cols = \"UserID, Username\";\nprivate const string Q = $\"SELECT {Cols} FROM Users WHERE Username = @Username\";")]
    [TestCase("cmd.CommandText = \"SELECT UserID FROM Users WHERE Email = @Email\";")]
    [TestCase("AddParameter(cmd, \"@Pattern\", EscapeLike(term) + \"%\", DbType.String);")]
    [TestCase("return $\"<h2>{InputValidator.EncodeForHtml(user.Username)}</h2>\";")]
    [TestCase("return \"<p>\" + InputValidator.EncodeForHtml(comment) + \"</p>\";")]
    [TestCase("var html = $\"<ul>{itemsHtml}</ul>\";")]
    [TestCase("errors.Add($\"Debe tener entre {Min} y {Max} caracteres.\");")]
    [TestCase("// cmd.CommandText = \"SELECT * FROM Users WHERE x = '\" + y + \"'\";")]
    public void Scanner_DoesNotFlagSafePattern(string code) =>
        Assert.That(SecurityScanner.ScanCSharp(code), Is.Empty);

    // ---------- 3) Escaneo de la aplicación real ----------

    [Test]
    public void ApplicationSourceCode_HasNoSqlInjectionOrXssFindings()
    {
        var root = SecurityScanner.FindRepositoryRoot();
        var files = Directory.EnumerateFiles(Path.Combine(root, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}")
                     && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}"))
            .ToList();
        Assert.That(files, Is.Not.Empty);

        var findings = files.SelectMany(f => SecurityScanner.ScanCSharp(File.ReadAllText(f), Path.GetRelativePath(root, f))).ToList();
        Assert.That(findings, Is.Empty, "Hallazgos:\n" + string.Join("\n", findings));
    }

    [Test]
    public void HtmlPages_HaveCspAndNoInlineScripts()
    {
        var root = SecurityScanner.FindRepositoryRoot();
        var pages = Directory.EnumerateFiles(root, "*.html", SearchOption.TopDirectoryOnly).ToList();
        Assert.That(pages, Has.Count.GreaterThanOrEqualTo(2), "webform.html y login.html");

        var findings = pages.SelectMany(p => SecurityScanner.ScanHtml(File.ReadAllText(p), Path.GetFileName(p))).ToList();
        Assert.That(findings, Is.Empty, "Hallazgos:\n" + string.Join("\n", findings));
    }
}
