using System.Security.Claims;
using Microsoft.Extensions.Time.Testing;
using SafeVault.Auth;
using SafeVault.Security;

namespace SafeVault.Tests;

[TestFixture]
public class TestAuthentication
{
    private const string Password = TestDatabase.ValidPassword;

    private TestDatabase _db = null!;
    private FakeTimeProvider _time = null!;
    private AuthService _auth = null!;

    [SetUp]
    public void SetUp()
    {
        _db = new TestDatabase();
        _time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
        _auth = _db.CreateAuthService(_time);
        Assert.That(_auth.Register("alice", "alice@safevault.com", Password).Succeeded, Is.True);
    }

    [TearDown]
    public void TearDown() => _db.Dispose();

    private string StoredHash(string username) =>
        (string)_db.Scalar("SELECT PasswordHash FROM Users WHERE Username = $p", username)!;

    // ---------- Hash de contraseñas ----------

    [Test]
    public void Register_StoresBcryptHash_NeverPlainText()
    {
        var hash = StoredHash("alice");
        Assert.That(hash, Is.Not.EqualTo(Password));
        Assert.That(hash, Does.Not.Contain(Password));
        Assert.That(hash, Does.Match(@"^\$2[aby]\$\d{2}\$.{53}$"), "formato bcrypt de 60 caracteres");
    }

    [Test]
    public void SamePassword_ProducesDifferentHashes_BecauseOfSalt()
    {
        Assert.That(_auth.Register("bob", "bob@safevault.com", Password).Succeeded, Is.True);
        Assert.That(StoredHash("bob"), Is.Not.EqualTo(StoredHash("alice")));
    }

    [Test]
    public void PasswordHasher_DefaultsToWorkFactor12_AndVerifies()
    {
        var hasher = new PasswordHasher();
        var hash = hasher.Hash(Password);
        Assert.That(hash, Does.StartWith("$2a$12$").Or.StartWith("$2b$12$"));
        Assert.That(hasher.Verify(Password, hash), Is.True);
        Assert.That(hasher.Verify(Password + "x", hash), Is.False);
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("not-a-bcrypt-hash")]
    [TestCase("$2a$04$corrupted")]
    public void PasswordHasher_InvalidHash_NeverVerifies(string? hash) =>
        Assert.That(new PasswordHasher(TestDatabase.TestWorkFactor).Verify(Password, hash), Is.False);

    // ---------- Inicio de sesión ----------

    [Test]
    public void Login_WithValidCredentials_ReturnsAuthenticatedPrincipal()
    {
        var result = _auth.Login("alice", Password);

        Assert.That(result.Status, Is.EqualTo(LoginStatus.Success));
        var principal = result.Principal!;
        Assert.That(principal.Identity!.IsAuthenticated, Is.True);
        Assert.That(principal.Identity.Name, Is.EqualTo("alice"));
        Assert.That(principal.IsInRole(Roles.User), Is.True);
        Assert.That(principal.IsInRole(Roles.Admin), Is.False);
        Assert.That(principal.FindFirst(ClaimTypes.Email)?.Value, Is.EqualTo("alice@safevault.com"));
    }

    [TestCase("S3guro!Vault#2025")]          // contraseña incorrecta
    [TestCase("s3guro!vault#2026")]          // distinta mayúscula/minúscula
    [TestCase("S3guro!Vault#2026 ")]         // espacio extra: no se recorta la contraseña
    [TestCase("")]
    [TestCase(null)]
    public void Login_WithInvalidPassword_Fails(string? password)
    {
        var result = _auth.Login("alice", password);
        Assert.That(result.Status, Is.EqualTo(LoginStatus.InvalidCredentials));
        Assert.That(result.Principal, Is.Null);
    }

    [Test]
    public void Login_UnknownUser_FailsExactlyLikeWrongPassword()
    {
        // Mismo estado para "no existe" y "contraseña errónea": no se pueden enumerar usuarios.
        var unknown = _auth.Login("mallory", Password);
        var wrong = _auth.Login("alice", "Wrong!Password123");
        Assert.That(unknown.Status, Is.EqualTo(LoginStatus.InvalidCredentials));
        Assert.That(unknown.Status, Is.EqualTo(wrong.Status));
        Assert.That(unknown.Principal, Is.Null);
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("   ")]
    public void Login_EmptyUsername_Fails(string? username) =>
        Assert.That(_auth.Login(username, Password).Succeeded, Is.False);

    [TestCaseSource(typeof(TestInputValidation), nameof(TestInputValidation.SqlInjectionPayloads))]
    public void Login_SqlInjectionInUsernameOrPassword_Fails(string payload)
    {
        Assert.That(_auth.Login(payload, Password).Succeeded, Is.False, "payload en usuario");
        Assert.That(_auth.Login("alice", payload).Succeeded, Is.False, "payload en contraseña");
        Assert.That(_auth.Login(payload, payload).Succeeded, Is.False, "payload en ambos");
        Assert.That(_db.TableExists("Users"), Is.True);
        Assert.That(_db.Repository.CountUsers(), Is.EqualTo(1));
    }

    [TestCaseSource(typeof(TestInputValidation), nameof(TestInputValidation.XssPayloads))]
    public void Login_XssPayloadAsUsername_Fails(string payload) =>
        Assert.That(_auth.Login(payload, Password).Succeeded, Is.False);

    [Test]
    public void Login_UserWithCorruptedHash_FailsWithoutException()
    {
        _db.Repository.AddUserUnvalidated("broken", "broken@safevault.com", passwordHash: "!");
        Assert.That(() => _auth.Login("broken", Password), Throws.Nothing);
        Assert.That(_auth.Login("broken", Password).Succeeded, Is.False);
    }

    // ---------- Política de contraseñas ----------

    [TestCase("short1!A")]                        // demasiado corta
    [TestCase("alllowercase123!")]                // sin mayúscula
    [TestCase("ALLUPPERCASE123!")]                // sin minúscula
    [TestCase("NoDigitsHere!!!x")]                // sin número
    [TestCase("NoSymbols12345678")]               // sin símbolo
    [TestCase("Contains\nNewLine1!")]             // carácter de control
    public void Register_WeakPassword_IsRejected(string password)
    {
        var result = _auth.Register("bob", "bob@safevault.com", password);
        Assert.That(result.Succeeded, Is.False);
        Assert.That(_db.Repository.GetUserByUsername("bob"), Is.Null);
    }

    [Test]
    public void Register_PasswordContainingUsername_IsRejected() =>
        Assert.That(_auth.Register("robert", "r@safevault.com", "Robert!Secure123").Succeeded, Is.False);

    [Test]
    public void Register_TooLongPassword_IsRejected() =>
        Assert.That(_auth.Register("bob", "bob@safevault.com", "Aa1!" + new string('x', 70)).Succeeded, Is.False);

    [Test]
    public void Register_DuplicateUsername_IsRejected() =>
        Assert.That(_auth.Register("alice", "other@safevault.com", Password).Succeeded, Is.False);

    // ---------- Protección contra fuerza bruta ----------

    [Test]
    public void Login_LocksAccount_AfterMaxFailedAttempts()
    {
        for (var i = 0; i < 4; i++)
            Assert.That(_auth.Login("alice", "Wrong!Password123").Status, Is.EqualTo(LoginStatus.InvalidCredentials));

        Assert.That(_auth.Login("alice", "Wrong!Password123").Status, Is.EqualTo(LoginStatus.InvalidCredentials));

        // Bloqueada: ni siquiera la contraseña correcta funciona.
        var locked = _auth.Login("alice", Password);
        Assert.That(locked.Status, Is.EqualTo(LoginStatus.LockedOut));
        Assert.That(locked.Principal, Is.Null);

        _time.Advance(TimeSpan.FromMinutes(14));
        Assert.That(_auth.Login("alice", Password).Status, Is.EqualTo(LoginStatus.LockedOut));

        _time.Advance(TimeSpan.FromMinutes(2)); // pasan los 15 minutos
        Assert.That(_auth.Login("alice", Password).Succeeded, Is.True);
    }

    [Test]
    public void SuccessfulLogin_ResetsFailedAttemptCounter()
    {
        for (var i = 0; i < 4; i++) _auth.Login("alice", "Wrong!Password123");
        Assert.That(_auth.Login("alice", Password).Succeeded, Is.True);

        for (var i = 0; i < 4; i++) _auth.Login("alice", "Wrong!Password123");
        Assert.That(_auth.Login("alice", Password).Succeeded, Is.True, "el contador debió reiniciarse");
    }

    [Test]
    public void Login_RehashesPassword_WhenWorkFactorIncreases()
    {
        var oldHash = StoredHash("alice");
        var stronger = _db.CreateAuthService(_time, new AuthOptions(WorkFactor: TestDatabase.TestWorkFactor + 1));

        Assert.That(stronger.Login("alice", Password).Succeeded, Is.True);
        var newHash = StoredHash("alice");
        Assert.That(newHash, Is.Not.EqualTo(oldHash));
        Assert.That(newHash, Does.Contain("$05$"));
        Assert.That(_auth.Login("alice", Password).Succeeded, Is.True, "el nuevo hash sigue verificando");
    }
}
