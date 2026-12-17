using SafeVault.Data;
using SafeVault.Security;

namespace SafeVault.Tests;

/// <summary>
/// Prueba la capa de datos AISLADA de la validación: aunque un payload llegara a la
/// base de datos, las consultas parametrizadas lo tratan como un valor literal.
/// </summary>
[TestFixture]
public class TestParameterizedQueries
{
    private TestDatabase _db = null!;
    private UserRepository Repo => _db.Repository;

    [SetUp]
    public void SetUp()
    {
        _db = new TestDatabase();
        _db.AddUser("alice");
        _db.AddUser("bob");
    }

    [TearDown]
    public void TearDown() => _db.Dispose();

    [TestCaseSource(typeof(TestInputValidation), nameof(TestInputValidation.SqlInjectionPayloads))]
    public void MaliciousPayload_IsStoredAsLiteralText_AndNeverExecuted(string payload)
    {
        // Se salta deliberadamente la validación para atacar directamente la consulta.
        Repo.AddUserUnvalidated(payload, "attacker@evil.com");

        Assert.That(_db.TableExists("Users"), Is.True, "DROP TABLE se ejecutó");
        Assert.That(Repo.CountUsers(), Is.EqualTo(3), "se borraron o insertaron filas de más");

        var stored = Repo.GetUserByUsername(payload);
        Assert.That(stored, Is.Not.Null);
        Assert.That(stored!.Username, Is.EqualTo(payload), "el payload debe guardarse tal cual");
    }

    [TestCase("alice' --")]
    [TestCase("' OR '1'='1")]
    [TestCase("' OR 1=1 --")]
    public void LoginBypass_IsNotPossible(string payload)
    {
        Assert.That(Repo.FindByCredentials(payload, "anything"), Is.Null);
        Assert.That(Repo.FindByCredentials("alice", payload), Is.Null);
        Assert.That(Repo.GetUserByEmail(payload), Is.Null);
    }

    [Test]
    public void LegitimateLookups_StillWork()
    {
        Assert.That(Repo.GetUserByUsername("alice")?.Email, Is.EqualTo("alice@safevault.com"));
        Assert.That(Repo.GetUserByEmail("BOB@safevault.com")?.Username, Is.EqualTo("bob"));
        Assert.That(Repo.FindByCredentials("alice", "alice@safevault.com"), Is.Not.Null);
        Assert.That(Repo.SearchUsers("al").Select(u => u.Username), Is.EqualTo(new[] { "alice" }));
    }

    [TestCase("%")]
    [TestCase("_")]
    [TestCase("%%")]
    [TestCase("_%")]
    public void LikeWildcards_CannotDumpTheTable(string term) =>
        Assert.That(Repo.SearchUsers(term), Is.Empty);

    [Test]
    public void EscapeLike_EscapesWildcardsAndEscapeChar() =>
        Assert.That(UserRepository.EscapeLike("a%b_c!d"), Is.EqualTo("a!%b!_c!!d"));

    [Test]
    public void DuplicateUser_IsRejectedWithoutLeakingDbDetails()
    {
        var ok = Repo.TryAddUser("alice", "other@safevault.com", "hash", Roles.User, out var errors);
        Assert.That(ok, Is.False);
        Assert.That(errors, Has.Count.EqualTo(1));
        Assert.That(errors[0], Does.Not.Contain("SQLite").And.Not.Contain("UNIQUE"));
    }
}
