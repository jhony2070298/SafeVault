using System.Security.Claims;
using SafeVault.Admin;
using SafeVault.Auth;
using SafeVault.Data;
using SafeVault.Security;

namespace SafeVault.Tests;

[TestFixture]
public class TestAuthorization
{
    private const string Anonymous = "anonymous";

    private TestDatabase _db = null!;
    private AuthService _auth = null!;
    private AdminPanel _panel = null!;
    private readonly AccessControl _acl = AccessControl.CreateDefault();

    [SetUp]
    public void SetUp()
    {
        _db = new TestDatabase();
        _auth = _db.CreateAuthService();
        _panel = new AdminPanel(_db.Repository, _auth);
        _db.AddUser("root", Roles.Admin);
        _db.AddUser("alice", Roles.User);
    }

    [TearDown]
    public void TearDown() => _db.Dispose();

    private ClaimsPrincipal LoginAs(string username)
    {
        var result = _auth.Login(username, TestDatabase.ValidPassword);
        Assert.That(result.Succeeded, Is.True, $"login de {username}");
        return result.Principal!;
    }

    private ClaimsPrincipal? PrincipalFor(string who) => who switch
    {
        Anonymous => null,
        Roles.Admin => LoginAs("root"),
        _ => LoginAs("alice"),
    };

    // ---------- Matriz de control de acceso por rol y ruta ----------

    [TestCase(Anonymous, "/", AccessDecision.Allowed)]
    [TestCase(Anonymous, "/login", AccessDecision.Allowed)]
    [TestCase(Anonymous, "/submit", AccessDecision.Allowed)]
    [TestCase(Anonymous, "/profile", AccessDecision.Unauthenticated)]
    [TestCase(Anonymous, "/vault/records", AccessDecision.Unauthenticated)]
    [TestCase(Anonymous, "/admin", AccessDecision.Unauthenticated)]
    [TestCase(Anonymous, "/admin/users", AccessDecision.Unauthenticated)]
    [TestCase(Roles.User, "/login", AccessDecision.Allowed)]
    [TestCase(Roles.User, "/profile", AccessDecision.Allowed)]
    [TestCase(Roles.User, "/vault/records", AccessDecision.Allowed)]
    [TestCase(Roles.User, "/admin", AccessDecision.Forbidden)]
    [TestCase(Roles.User, "/admin/users", AccessDecision.Forbidden)]
    [TestCase(Roles.User, "/admin/users/1/role", AccessDecision.Forbidden)]
    [TestCase(Roles.Admin, "/profile", AccessDecision.Allowed)]
    [TestCase(Roles.Admin, "/vault/records", AccessDecision.Allowed)]
    [TestCase(Roles.Admin, "/admin", AccessDecision.Allowed)]
    [TestCase(Roles.Admin, "/admin/users", AccessDecision.Allowed)]
    public void AccessMatrix(string who, string path, AccessDecision expected) =>
        Assert.That(_acl.Authorize(PrincipalFor(who), path), Is.EqualTo(expected));

    [TestCase(Anonymous, AccessDecision.Unauthenticated)]
    [TestCase(Roles.User, AccessDecision.Forbidden)]
    [TestCase(Roles.Admin, AccessDecision.Forbidden)]
    public void UnknownRoutes_AreDeniedByDefault(string who, AccessDecision expected)
    {
        Assert.That(_acl.Authorize(PrincipalFor(who), "/debug"), Is.EqualTo(expected));
        Assert.That(_acl.Authorize(PrincipalFor(who), "/backup.sql"), Is.EqualTo(expected));
    }

    [TestCase("/ADMIN")]
    [TestCase("/Admin/Users")]
    [TestCase("/admin/")]
    [TestCase("//admin")]
    [TestCase("/./admin")]
    [TestCase("/login/../admin")]
    [TestCase("/profile/../../admin/users")]
    [TestCase("/%61dmin")]                // 'a' codificada
    [TestCase("/admin%2Fusers")]          // '/' codificada
    [TestCase("/%2561dmin")]              // doble codificación
    [TestCase("\\admin")]
    [TestCase("/admin?role=user")]
    [TestCase("/admin#x")]
    [TestCase("/admin%00")]               // byte nulo
    [TestCase("")]
    [TestCase(null)]
    public void PathManipulation_CannotBypassAdminRule(string? path)
    {
        Assert.That(_acl.Authorize(LoginAs("alice"), path), Is.EqualTo(AccessDecision.Forbidden), "usuario normal");
        Assert.That(_acl.Authorize(null, path), Is.EqualTo(AccessDecision.Unauthenticated), "anónimo");
    }

    [Test]
    public void ForgedIdentity_IsNotTreatedAsAuthenticated()
    {
        // Identidad sin tipo de autenticación (no autenticada) aunque diga ser admin.
        var unauthenticated = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, Roles.Admin)]));
        // Identidad emitida por otro esquema que SafeVault no reconoce.
        var foreign = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, Roles.Admin)], "Cookie-From-Elsewhere"));

        Assert.That(_acl.Authorize(unauthenticated, "/admin"), Is.EqualTo(AccessDecision.Unauthenticated));
        Assert.That(_acl.Authorize(foreign, "/admin"), Is.EqualTo(AccessDecision.Unauthenticated));
    }

    [Test]
    public void AccessControl_RejectsUnknownRolesInRules() =>
        Assert.That(() => new AccessControl().Allow("/x", "superuser"), Throws.ArgumentException);

    // ---------- Panel de administración (autorización a nivel de función) ----------

    [Test]
    public void AdminPanel_Admin_CanListUsers()
    {
        var users = _panel.ListUsers(LoginAs("root"));
        Assert.That(users.Select(u => u.Username), Is.EquivalentTo(new[] { "root", "alice" }));
    }

    [Test]
    public void AdminPanel_RegularUser_IsForbidden()
    {
        var alice = LoginAs("alice");
        Assert.That(() => _panel.ListUsers(alice), Throws.TypeOf<ForbiddenException>());
        Assert.That(() => _panel.ChangeRole(alice, "alice", Roles.Admin), Throws.TypeOf<ForbiddenException>());
        Assert.That(() => _panel.CreateUser(alice, "eve", "eve@safevault.com", TestDatabase.ValidPassword, Roles.Admin),
            Throws.TypeOf<ForbiddenException>());
        Assert.That(_db.Repository.GetUserByUsername("alice")!.Role, Is.EqualTo(Roles.User), "no hubo escalada");
        Assert.That(_db.Repository.GetUserByUsername("eve"), Is.Null);
    }

    [Test]
    public void AdminPanel_Anonymous_RequiresAuthentication() =>
        Assert.That(() => _panel.ListUsers(null), Throws.TypeOf<AuthenticationRequiredException>());

    [Test]
    public void PublicRegistration_AlwaysAssignsUserRole()
    {
        Assert.That(_auth.Register("eve", "eve@safevault.com", TestDatabase.ValidPassword).Succeeded, Is.True);
        Assert.That(_db.Repository.GetUserByUsername("eve")!.Role, Is.EqualTo(Roles.User));
        Assert.That(_acl.Authorize(LoginAs("eve"), "/admin"), Is.EqualTo(AccessDecision.Forbidden));
    }

    [Test]
    public void Admin_CanCreateAnotherAdmin_WhoThenAccessesAdminPanel()
    {
        var result = _panel.CreateUser(LoginAs("root"), "carol", "carol@safevault.com", TestDatabase.ValidPassword, Roles.Admin);
        Assert.That(result.Succeeded, Is.True);
        Assert.That(_acl.Authorize(LoginAs("carol"), "/admin/users"), Is.EqualTo(AccessDecision.Allowed));
    }

    [Test]
    public void Admin_CannotAssignInvalidRole()
    {
        var root = LoginAs("root");
        Assert.That(_panel.CreateUser(root, "dave", "dave@safevault.com", TestDatabase.ValidPassword, "superuser").Succeeded, Is.False);
        Assert.That(() => _panel.ChangeRole(root, "alice", "superuser"), Throws.ArgumentException);
    }

    [Test]
    public void PromotedUser_GainsAdminAccess_OnNextLogin()
    {
        Assert.That(_panel.ChangeRole(LoginAs("root"), "alice", Roles.Admin), Is.True);
        var alice = LoginAs("alice");
        Assert.That(_acl.Authorize(alice, "/admin"), Is.EqualTo(AccessDecision.Allowed));
        Assert.That(() => _panel.ListUsers(alice), Throws.Nothing);
    }

    [Test]
    public void DemotedAdmin_LosesAdminPanelAccess_EvenWithOldSession()
    {
        _db.AddUser("bob", Roles.Admin);
        var oldBobSession = LoginAs("bob"); // sesión emitida mientras era admin

        Assert.That(_panel.ChangeRole(LoginAs("root"), "bob", Roles.User), Is.True);

        // El panel re-verifica el rol contra la BD: la sesión antigua ya no sirve.
        Assert.That(() => _panel.ListUsers(oldBobSession), Throws.TypeOf<ForbiddenException>());
        // Y una sesión nueva ya no lleva el rol admin.
        Assert.That(_acl.Authorize(LoginAs("bob"), "/admin"), Is.EqualTo(AccessDecision.Forbidden));
    }

    [Test]
    public void TamperedRoleClaim_IsRejectedByAdminPanel()
    {
        // Un atacante fabrica una identidad "SafeVault" con el id de alice y rol admin.
        var alice = _db.Repository.GetUserByUsername("alice")!;
        var forged = AuthService.CreatePrincipal(alice with { Role = Roles.Admin });

        Assert.That(() => _panel.ListUsers(forged), Throws.TypeOf<ForbiddenException>());
        Assert.That(() => _panel.ChangeRole(forged, "alice", Roles.Admin), Throws.TypeOf<ForbiddenException>());
        Assert.That(_db.Repository.GetUserByUsername("alice")!.Role, Is.EqualTo(Roles.User));
    }

    [Test]
    public void Admin_CannotRemoveOwnAdminRole()
    {
        var root = LoginAs("root");
        Assert.That(() => _panel.ChangeRole(root, "root", Roles.User), Throws.InvalidOperationException);
        Assert.That(_db.Repository.GetUserByUsername("root")!.Role, Is.EqualTo(Roles.Admin));
    }

    [Test]
    public void ChangeRole_UnknownOrMaliciousUsername_ChangesNothing()
    {
        var root = LoginAs("root");
        Assert.That(_panel.ChangeRole(root, "nobody", Roles.Admin), Is.False);
        Assert.That(_panel.ChangeRole(root, "' OR '1'='1", Roles.Admin), Is.False);
        Assert.That(_db.Repository.GetAllUsers().Count(u => u.Role == Roles.Admin), Is.EqualTo(1));
    }

    [Test]
    public void FailedLogin_GivesNoAccess()
    {
        var failed = _auth.Login("root", "Wrong!Password123");
        Assert.That(failed.Succeeded, Is.False);
        Assert.That(_acl.Authorize(failed.Principal, "/admin"), Is.EqualTo(AccessDecision.Unauthenticated));
        Assert.That(() => _panel.ListUsers(failed.Principal), Throws.TypeOf<AuthenticationRequiredException>());
    }
}
