using SafeVault.Auth;
using SafeVault.Data;
using SafeVault.Security;

namespace SafeVault.Web;

public sealed record SubmitResult(bool Success, string Html);

/// <summary>
/// Lógica del endpoint POST /submit de webform.html (registro):
/// 1) valida y sanea las entradas, 2) guarda el usuario con la contraseña en hash bcrypt
/// mediante consultas parametrizadas, 3) genera la respuesta HTML codificando TODO dato
/// de usuario (también los errores). La contraseña nunca se refleja en la respuesta.
/// </summary>
public sealed class SubmitHandler(AuthService authService, UserRepository repository)
{
    public SubmitResult Handle(string? username, string? email, string? password)
    {
        var result = authService.Register(username, email, password);
        if (result.Succeeded)
        {
            // [SV-02] Se busca por el nombre canónico (minúsculas) que se guardó.
            var user = repository.GetUserByUsername(InputValidator.ValidateUsername(username).Value)!;
            return new SubmitResult(true, RenderProfile(user));
        }

        // Convención: las variables terminadas en "Html" contienen marcado YA codificado.
        var errorItemsHtml = string.Concat(result.Errors.Select(e => $"<li>{InputValidator.EncodeForHtml(e)}</li>"));
        // Se refleja el usuario recibido para que lo corrija: codificado y recortado
        // ([SV-03] antes se reflejaba completo, permitiendo respuestas de megabytes).
        return new SubmitResult(false,
            $"<div class=\"error\"><p>Datos inválidos para: {InputValidator.EncodeForHtml(ForDisplay(username))}</p><ul>{errorItemsHtml}</ul></div>");
    }

    private static string ForDisplay(string? input)
    {
        var value = InputValidator.Sanitize(input);
        return value.Length <= InputValidator.UsernameMaxLength ? value : value[..InputValidator.UsernameMaxLength] + "…";
    }

    public static string RenderProfile(User user) =>
        $"<div class=\"profile\"><h2>{InputValidator.EncodeForHtml(user.Username)}</h2>" +
        $"<p>{InputValidator.EncodeForHtml(user.Email)}</p></div>";
}
