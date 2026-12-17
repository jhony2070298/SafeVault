// Tests/TestInputValidation.cs
using SafeVault.Data;
using SafeVault.Security;
using SafeVault.Web;

namespace SafeVault.Tests;

[TestFixture]
public class TestInputValidation
{
    // ---------- Payloads de ataque ----------

    public static readonly string[] SqlInjectionPayloads =
    [
        "' OR '1'='1",
        "' OR 1=1 --",
        "admin'--",
        "admin' #",
        "'; DROP TABLE Users; --",
        "1; DELETE FROM Users",
        "' UNION SELECT UserID, Username, Email FROM Users --",
        "x' AND SLEEP(5) --",
        "'; EXEC xp_cmdshell('dir'); --",
        "\" OR \"\"=\"",
        "admin'/**/OR/**/'1'='1",
    ];

    public static readonly string[] XssPayloads =
    [
        "<script>alert('XSS')</script>",
        "<SCRIPT SRC=//evil.example/x.js></SCRIPT>",
        "<img src=x onerror=alert(1)>",
        "<svg/onload=alert(1)>",
        "<iframe src=\"javascript:alert(1)\"></iframe>",
        "\"><script>alert(document.cookie)</script>",
        "javascript:alert(1)",
        "<body onload=alert(1)>",
        "&lt;script&gt;alert(1)&lt;/script&gt;",
        "＜script＞alert(1)＜/script＞",          // homoglifos de ancho completo
        "<scr\u0000ipt>alert(1)</scr\u0000ipt>",  // byte nulo intercalado
    ];

    private TestDatabase _db = null!;

    [SetUp]
    public void SetUp() => _db = new TestDatabase();

    [TearDown]
    public void TearDown() => _db.Dispose();

    // ---------- Pruebas solicitadas por la plantilla ----------

    [Test]
    public void TestForSQLInjection()
    {
        Assert.That(_db.AddUser("alice"), Is.Not.Null);

        foreach (var payload in SqlInjectionPayloads)
        {
            // 1) La validación rechaza el payload como username...
            Assert.That(InputValidator.ValidateUsername(payload).IsValid, Is.False, $"username aceptado: {payload}");
            // ...y como email.
            Assert.That(InputValidator.ValidateEmail(payload).IsValid, Is.False, $"email aceptado: {payload}");
            Assert.That(_db.CreateAuthService().Register(payload, "x@safevault.com", TestDatabase.ValidPassword).Succeeded, Is.False);

            // 2) Las consultas parametrizadas no se dejan manipular (login bypass / volcado).
            Assert.That(_db.Repository.GetUserByUsername(payload), Is.Null, $"bypass con: {payload}");
            Assert.That(_db.Repository.FindByCredentials(payload, payload), Is.Null, $"bypass con: {payload}");
            Assert.That(_db.Repository.SearchUsers(payload), Is.Empty, $"volcado con: {payload}");
        }

        // 3) La tabla y sus datos siguen intactos.
        Assert.That(_db.TableExists("Users"), Is.True);
        Assert.That(_db.Repository.CountUsers(), Is.EqualTo(1));
    }

    [Test]
    public void TestForXSS()
    {
        var handler = new SubmitHandler(_db.CreateAuthService(), _db.Repository);

        foreach (var payload in XssPayloads)
        {
            // 1) Detección / rechazo en la entrada.
            Assert.That(InputValidator.ValidateUsername(payload).IsValid, Is.False, $"username aceptado: {payload}");
            Assert.That(InputValidator.ValidateEmail(payload + "@x.com").IsValid, Is.False);

            // 2) El formulario rechaza el envío y la respuesta no contiene HTML activo.
            var result = handler.Handle(payload, "victim@safevault.com", TestDatabase.ValidPassword);
            Assert.That(result.Success, Is.False);
            AssertNoActiveHtml(result.Html, payload);
        }

        Assert.That(_db.Repository.CountUsers(), Is.Zero, "ningún payload XSS debió almacenarse");
    }

    // ---------- Validación: casos válidos y límites ----------

    [TestCase("alice")]
    [TestCase("john.doe")]
    [TestCase("user_123")]
    [TestCase("a-b")]
    public void ValidUsernames_AreAccepted(string username) =>
        Assert.That(InputValidator.ValidateUsername(username).IsValid, Is.True);

    [TestCase(null)]
    [TestCase("")]
    [TestCase("   ")]
    [TestCase("ab")]                 // demasiado corto
    [TestCase("john doe")]           // espacio
    [TestCase("josé")]               // fuera de la lista blanca
    [TestCase("user@name")]
    public void InvalidUsernames_AreRejected(string? username) =>
        Assert.That(InputValidator.ValidateUsername(username).IsValid, Is.False);

    [Test]
    public void TooLongUsername_IsRejected() =>
        Assert.That(InputValidator.ValidateUsername(new string('a', 51)).IsValid, Is.False);

    [TestCase("alice@safevault.com")]
    [TestCase("first.last+tag@sub.example.org")]
    public void ValidEmails_AreAccepted(string email) =>
        Assert.That(InputValidator.ValidateEmail(email).IsValid, Is.True);

    [TestCase("plainaddress")]
    [TestCase("@no-local.com")]
    [TestCase("a@b")]
    [TestCase("a b@c.com")]
    [TestCase("Alice <alice@safevault.com>")]
    [TestCase("x@y.com\r\nBcc: victim@z.com")]   // inyección de cabeceras
    public void InvalidEmails_AreRejected(string email) =>
        Assert.That(InputValidator.ValidateEmail(email).IsValid, Is.False);

    [Test]
    public void TooLongEmail_IsRejected() =>
        Assert.That(InputValidator.ValidateEmail(new string('a', 95) + "@x.com").IsValid, Is.False);

    [Test]
    public void Sanitize_RemovesControlCharsAndTrims()
    {
        Assert.That(InputValidator.Sanitize("  ali\u0000ce​\r\n "), Is.EqualTo("alice"));
        Assert.That(InputValidator.Sanitize(null), Is.Empty);
    }

    [Test]
    public void ValidateEmail_NormalizesToLowerCase() =>
        Assert.That(InputValidator.ValidateEmail("Alice@SafeVault.COM").Value, Is.EqualTo("alice@safevault.com"));

    // ---------- Codificación de salida ----------

    [TestCaseSource(nameof(XssPayloads))]
    public void EncodeForHtml_NeutralizesPayload(string payload) =>
        AssertNoActiveHtml(InputValidator.EncodeForHtml(payload), payload);

    [Test]
    public void SubmitHandler_ValidSubmission_RendersEncodedProfile()
    {
        var result = new SubmitHandler(_db.CreateAuthService(), _db.Repository).Handle("  alice ", "Alice@SafeVault.com", TestDatabase.ValidPassword);
        Assert.That(result.Success, Is.True);
        Assert.That(result.Html, Does.Contain("<h2>alice</h2>"));
        Assert.That(result.Html, Does.Contain("alice@safevault.com"));
    }

    [Test]
    public void RenderProfile_EncodesStoredMaliciousData()
    {
        // Aunque un dato malicioso ya estuviera en la BD (p. ej. datos heredados),
        // la salida lo codifica y el navegador no lo ejecuta.
        var html = SubmitHandler.RenderProfile(new User(1, "<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>"));
        Assert.That(html, Does.Contain("&lt;script&gt;alert(1)&lt;/script&gt;"));
        Assert.That(html, Does.Contain("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;"));
        AssertNoActiveHtml(html, "stored payload");
    }

    private static void AssertNoActiveHtml(string html, string payload)
    {
        Assert.That(html, Does.Not.Contain("<script").IgnoreCase, $"script sin codificar: {payload}");
        Assert.That(html, Does.Not.Contain("<img").IgnoreCase, $"img sin codificar: {payload}");
        Assert.That(html, Does.Not.Contain("<svg").IgnoreCase, $"svg sin codificar: {payload}");
        Assert.That(html, Does.Not.Contain("<iframe").IgnoreCase, $"iframe sin codificar: {payload}");
        Assert.That(html, Does.Not.Contain("<body").IgnoreCase, $"body sin codificar: {payload}");
        // El payload (ya saneado) nunca debe aparecer literal si contiene caracteres HTML.
        var raw = InputValidator.Sanitize(payload);
        if (raw.IndexOfAny(['<', '>', '"']) >= 0)
            Assert.That(html, Does.Not.Contain(raw), $"payload reflejado sin codificar: {payload}");
    }
}
