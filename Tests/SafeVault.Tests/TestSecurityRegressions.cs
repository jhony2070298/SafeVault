using System.Diagnostics;
using System.Security.Claims;
using SafeVault.Admin;
using SafeVault.Auth;
using SafeVault.Security;
using SafeVault.Web;

namespace SafeVault.Tests;

/// <summary>
/// Actividad 3: pruebas de regresión para las vulnerabilidades encontradas en la auditoría
/// (ver AUDITORIA_SEGURIDAD.md). Cada prueba reproduce el ataque concreto que funcionaba
/// antes de la corrección.
/// </summary>
[TestFixture]
public class TestSecurityRegressions
{
    private TestDatabase _db = null!;
    private AuthService _auth = null!;

    [SetUp]
    public void SetUp()
    {
        _db = new TestDatabase();
        _auth = _db.CreateAuthService();
        _db.AddUser("root", Roles.Admin);
        _db.AddUser("alice");
    }

    [TearDown]
    public void TearDown() => _db.Dispose();

    private ClaimsPrincipal LoginAs(string username) => _auth.Login(username, TestDatabase.ValidPassword).Principal!;

    // ---------- SV-01: confusión de roles con varias identidades ----------

    [Test]
    public void SV01_ExtraIdentityWithAdminRole_DoesNotGrantAdminRoutes()
    {
        // Un componente (middleware, cabecera, token de otro sistema) añade una segunda
        // identidad NO autenticada con rol admin al usuario "alice".
        var alice = LoginAs("alice");
        alice.AddIdentity(new ClaimsIdentity([new Claim(ClaimTypes.Role, Roles.Admin)]));

        Assert.That(alice.IsInRole(Roles.Admin), Is.True, "precondición: ClaimsPrincipal.IsInRole mira TODAS las identidades");
        Assert.That(AccessControl.CreateDefault().Authorize(alice, "/admin"), Is.EqualTo(AccessDecision.Forbidden));
    }

    [Test]
    public void SV01_ExtraIdentityWithAdminId_DoesNotGrantAdminPanel()
    {
        var root = _db.Repository.GetUserByUsername("root")!;
        // Identidad inyectada ANTES de la legítima, con el id del admin.
        var forged = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, root.UserId.ToString()),
            new Claim(ClaimTypes.Role, Roles.Admin),
        ]));
        forged.AddIdentity((ClaimsIdentity)LoginAs("alice").Identity!);

        var panel = new AdminPanel(_db.Repository, _auth);
        Assert.That(() => panel.ListUsers(forged), Throws.InstanceOf<UnauthorizedAccessException>());
    }

    // ---------- SV-02: suplantación por nombres que sólo difieren en mayúsculas ----------

    [TestCase("Alice")]
    [TestCase("ALICE")]
    [TestCase("Root")]
    public void SV02_CaseVariantOfExistingUsername_CannotRegister(string username)
    {
        var result = _auth.Register(username, $"other-{username}@safevault.com", TestDatabase.ValidPassword);
        Assert.That(result.Succeeded, Is.False, $"'{username}' suplantaría a un usuario existente");
        Assert.That(_db.Repository.CountUsers(), Is.EqualTo(2));
    }

    [Test]
    public void SV02_LoginIsCaseInsensitiveForUsername_ButNotForPassword()
    {
        Assert.That(_auth.Login("ALICE", TestDatabase.ValidPassword).Succeeded, Is.True);
        Assert.That(_auth.Login("ALICE", TestDatabase.ValidPassword.ToUpperInvariant()).Succeeded, Is.False);
    }

    // ---------- SV-03: entradas enormes (DoS / excepción por timeout de regex) ----------

    private static readonly string[] HugeInputs =
    [
        new string('a', 2_000_000),
        string.Concat(Enumerable.Repeat("a-", 1_000_000)) + "!",
        "a@" + string.Concat(Enumerable.Repeat("a.", 1_000_000)) + "!",
        string.Concat(Enumerable.Repeat("<script>", 250_000)),
        string.Concat(Enumerable.Repeat("' OR ", 400_000)),
    ];

    [TestCaseSource(nameof(HugeInputs))]
    public void SV03_HugeInput_IsRejectedFast_WithoutExceptions(string input)
    {
        var sw = Stopwatch.StartNew();
        Assert.That(() =>
        {
            Assert.That(InputValidator.ValidateUsername(input).IsValid, Is.False);
            Assert.That(InputValidator.ValidateEmail(input).IsValid, Is.False);
            Assert.That(InputValidator.ValidateSearchTerm(input).IsValid, Is.False);
            Assert.That(_auth.Login(input, input).Succeeded, Is.False);
            Assert.That(_db.Repository.SearchUsers(input), Is.Empty);
            Assert.That(new SubmitHandler(_auth, _db.Repository).Handle(input, input, input).Success, Is.False);
        }, Throws.Nothing);
        Assert.That(sw.Elapsed, Is.LessThan(TimeSpan.FromSeconds(2)), "la validación debe cortar antes de procesar");
    }

    [Test]
    public void SV03_HugeInput_IsNotReflectedInErrorPage()
    {
        var html = new SubmitHandler(_auth, _db.Repository).Handle(new string('a', 100_000), "x", "y").Html;
        Assert.That(html.Length, Is.LessThan(5_000), "no se debe reflejar un payload gigante");
    }

    // ---------- SV-04: contador de intentos fallidos no atómico ----------

    [Test]
    public void SV04_FailedAttempts_AreCountedAtomicallyInTheDatabase()
    {
        var alice = _db.Repository.GetUserByUsername("alice")!;
        var lockoutEnd = DateTime.UtcNow.AddMinutes(15);

        // Simula 5 peticiones concurrentes que leyeron el mismo estado (0 fallos):
        // con lectura-modificación-escritura todas escribirían "1" y nunca se bloquearía.
        for (var i = 0; i < 5; i++)
            _db.Repository.RegisterFailedLogin(alice.UserId, maxAttempts: 5, lockoutEnd);

        Assert.That(_auth.Login("alice", TestDatabase.ValidPassword).Status, Is.EqualTo(LoginStatus.LockedOut));
    }

    [Test]
    public void SV04_ParallelBruteForce_StillLocksTheAccount()
    {
        Parallel.For(0, 12, new ParallelOptions { MaxDegreeOfParallelism = 6 }, _ =>
        {
            try { _auth.Login("alice", "Wrong!Password123"); }
            catch (Microsoft.Data.Sqlite.SqliteException) { /* bloqueo de SQLite en memoria: se ignora */ }
        });
        Assert.That(_auth.Login("alice", TestDatabase.ValidPassword).Status, Is.EqualTo(LoginStatus.LockedOut));
    }

    // ---------- Ataques XSS de extremo a extremo por los campos del formulario ----------

    public static IEnumerable<TestCaseData> XssThroughFormFields()
    {
        foreach (var p in TestInputValidation.XssPayloads)
        {
            yield return new TestCaseData(p, "ok@safevault.com", TestDatabase.ValidPassword).SetName($"XSS en username: {Short(p)}");
            yield return new TestCaseData("mallory", p, TestDatabase.ValidPassword).SetName($"XSS en email: {Short(p)}");
            yield return new TestCaseData("mallory", "ok@safevault.com", p).SetName($"XSS en password: {Short(p)}");
        }
    }

    private static string Short(string s) => new([.. s.Take(25).Select(c => char.IsControl(c) ? '?' : c)]);

    [TestCaseSource(nameof(XssThroughFormFields))]
    public void XssThroughAnyFormField_IsBlockedAndNeverReflectedRaw(string username, string email, string password)
    {
        var result = new SubmitHandler(_auth, _db.Repository).Handle(username, email, password);

        Assert.That(result.Html, Does.Not.Contain("<script").IgnoreCase);
        Assert.That(result.Html, Does.Not.Match("<[a-z]+[^>]*\\son[a-z]+\\s*=").IgnoreCase, "manejador de eventos activo");
        Assert.That(result.Html, Does.Not.Contain("<svg").IgnoreCase.And.Not.Contain("<iframe").IgnoreCase.And.Not.Contain("<img").IgnoreCase);
        Assert.That(result.Html, Does.Not.Contain(password).Or.Contain("&"), "la contraseña nunca se refleja en claro");
        Assert.That(_db.Repository.GetAllUsers().Any(u => u.Username.Contains('<') || u.Email.Contains('<')), Is.False);
    }

    // ---------- Inyección SQL de extremo a extremo por los campos del formulario ----------

    [TestCaseSource(typeof(TestInputValidation), nameof(TestInputValidation.SqlInjectionPayloads))]
    public void SqlInjectionThroughEveryEntryPoint_IsBlocked(string payload)
    {
        var handler = new SubmitHandler(_auth, _db.Repository);
        var panel = new AdminPanel(_db.Repository, _auth);

        Assert.That(handler.Handle(payload, "x@safevault.com", TestDatabase.ValidPassword).Success, Is.False);
        Assert.That(handler.Handle("mallory", payload, TestDatabase.ValidPassword).Success, Is.False);
        Assert.That(_auth.Login(payload, payload).Succeeded, Is.False);
        Assert.That(_auth.Login("root", payload).Succeeded, Is.False);
        Assert.That(_db.Repository.SearchUsers(payload), Is.Empty);
        Assert.That(_db.Repository.GetUserByEmail(payload), Is.Null);
        Assert.That(panel.ChangeRole(LoginAs("root"), payload, Roles.Admin), Is.False);

        Assert.That(_db.TableExists("Users"), Is.True);
        Assert.That(_db.Repository.CountUsers(), Is.EqualTo(2));
        Assert.That(_db.Repository.GetUserByUsername("alice")!.Role, Is.EqualTo(Roles.User));
    }
}
