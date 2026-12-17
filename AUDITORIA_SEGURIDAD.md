# SafeVault — Auditoría de seguridad (Actividad 3)

**Alcance:** todo el código de `src/SafeVault`, `database.sql`, `webform.html` y `login.html` tras las Actividades 1 y 2.
**Método:**

1. Revisión manual de cada consulta SQL, de cada punto donde se genera HTML y de cada entrada de formulario.
2. Pruebas de ataque escritas **antes** de corregir. Cada vulnerabilidad se confirmó con una prueba que fallaba contra el código original.
3. Escáner estático automático (`Tests/SafeVault.Tests/Scanning/SecurityScanner.cs`) que corre en cada `dotnet test`.

## Resumen

| Área | Resultado |
|---|---|
| Concatenación de cadenas en SQL | **Sin hallazgos.** Las 13 consultas son constantes con parámetros (`@Username`, `@Email`…). El escáner lo verifica en cada ejecución. |
| Salida HTML sin codificar (XSS) | **Sin hallazgos.** Todo dato de usuario pasa por `InputValidator.EncodeForHtml`. Las páginas tienen CSP y no hay scripts en línea. |
| Falta de saneamiento en formularios | **1 hallazgo** (SV-03): las entradas enormes no se acotaban. |
| Hallazgos adicionales (autenticación y autorización) | **3 hallazgos** (SV-01, SV-02, SV-04). |

Pruebas: 161 → **246**, todas superadas.

## Hallazgos y correcciones

### SV-01 — Confusión de roles con varias identidades (Alta)

- **Dónde:** `AccessControl.Authorize` y `AdminPanel.EnsureAdmin`.
- **Problema:** se usaba `ClaimsPrincipal.IsInRole` / `FindFirst`, que recorren **todas** las identidades del usuario. Si cualquier otro componente añadía una identidad (aunque no estuviera autenticada) con el claim `role=admin`, un usuario normal obtenía acceso a `/admin`.
- **Prueba que lo demostró:** `SV01_ExtraIdentityWithAdminRole_DoesNotGrantAdminRoutes` devolvía `Allowed` en lugar de `Forbidden`.
- **Corrección:** `AccessControl.GetSafeVaultIdentity` toma la **única** identidad autenticada emitida por SafeVault, y los roles y el id se leen solo de ella. El panel de administración ya estaba protegido por la segunda comprobación del rol en la base de datos; ahora además usa la identidad correcta.

### SV-02 — Suplantación con nombres que solo difieren en mayúsculas (Media)

- **Dónde:** `InputValidator.ValidateUsername` y la restricción `UNIQUE` de la tabla.
- **Problema:** con `alice` registrado, un atacante podía registrar `Alice` o `ALICE` como otra cuenta. Eso sirve para suplantar a otro usuario ante terceros. En MySQL el resultado dependía de la intercalación (collation) de la columna.
- **Prueba:** `SV02_CaseVariantOfExistingUsername_CannotRegister` (3 casos).
- **Corrección:** el nombre se guarda y se busca siempre en forma canónica (minúsculas). La restricción `CHECK` de la base de datos lo exige, y `database.sql` incluye el script de migración. El inicio de sesión ignora mayúsculas en el usuario, pero **no** en la contraseña.

### SV-03 — Entradas sin límite de tamaño: ReDoS / error 500 y reflejo gigante (Media)

- **Dónde:** `InputValidator` (todas las validaciones) y `SubmitHandler`.
- **Problema:**
  1. Las expresiones regulares se evaluaban sobre la entrada completa. Con unos 2 MB de `a-a-a-…` o `' OR ' OR …` se agotaba el tiempo de 250 ms y se lanzaba `RegexMatchTimeoutException` sin capturar. En una aplicación web eso es un error 500, y repetido, un ataque de denegación de servicio.
  2. La página de error reflejaba el nombre de usuario completo (codificado, pero de megabytes).
- **Prueba:** `SV03_HugeInput_IsRejectedFast_WithoutExceptions` (5 cargas) y `SV03_HugeInput_IsNotReflectedInErrorPage`.
- **Corrección:**
  - `MaxRawInputLength = 256`: la longitud se comprueba antes de normalizar o evaluar ninguna expresión regular.
  - Las comprobaciones son "fail closed": si se agota el tiempo, la entrada se trata como maliciosa en vez de lanzar la excepción.
  - El reflejo en la página de error se recorta a 50 caracteres.
  - Las contraseñas de tamaño absurdo no llegan a bcrypt.

### SV-04 — Bloqueo por fuerza bruta evitable con peticiones en paralelo (Media)

- **Dónde:** `AuthService.RegisterFailure` y `UserRepository.UpdateLoginState`.
- **Problema:** el contador de fallos se leía, se incrementaba en C# y se volvía a escribir. Varias peticiones simultáneas leían el mismo valor (0), todas escribían 1, y la cuenta nunca se bloqueaba.
- **Prueba:** `SV04_ParallelBruteForce_StillLocksTheAccount`: 12 intentos en paralelo y después la contraseña correcta entraba. Repetida 8 veces tras la corrección, siempre estable.
- **Corrección:** `UserRepository.RegisterFailedLogin` hace un único `UPDATE … SET FailedLoginAttempts = FailedLoginAttempts + 1` atómico en la base de datos. `LockoutEndUtc` se asigna primero porque MySQL evalúa el `SET` de izquierda a derecha. Además, cuando la cuenta está bloqueada también se verifica contra un hash ficticio, para que el tiempo de respuesta no revele el bloqueo.

## Verificación de SQL Injection y XSS (pasos 2 a 4)

- **Escáner estático** (`TestStaticSecurityScan`): detecta 13 patrones vulnerables típicos, entre ellos:
  - `"SELECT … '" + x + "'"`;
  - `$"… WHERE Email = '{email}'"`;
  - `string.Format`;
  - `CommandText +=`;
  - `$"<h2>{x}</h2>"`;
  - `"<p>" + x`;
  - `Html.Raw`, `innerHTML`, `document.write`.

  No da falsos positivos con los patrones seguros (constantes, parámetros, `EncodeForHtml`). Sobre el código real de `src` da **0 hallazgos**. Se comprobó que no es un falso negativo inyectando temporalmente un archivo vulnerable: detectó los tres patrones.
- **Ataques de extremo a extremo** (`TestSecurityRegressions`):
  - **SQL:** 11 cargas de inyección por cada punto de entrada (registro de usuario y email, login de usuario y contraseña, búsqueda, búsqueda por email, cambio de rol). La tabla sigue existiendo, el número de filas no cambia y no hay escalada de rol.
  - **XSS:** 11 cargas en cada campo del formulario (usuario, email y contraseña, 33 casos). La respuesta no contiene `<script>`, manejadores `on*=` activos, `<svg>`, `<iframe>` ni `<img>`; nada malicioso queda guardado y la contraseña nunca se refleja.

## Riesgos residuales y recomendaciones

- **CSRF:** los formularios tienen el campo `__RequestVerificationToken`, pero todavía no existe la capa HTTP que lo emita y lo valide. Al montar la aplicación ASP.NET Core hay que activar la protección antifalsificación (`[ValidateAntiForgeryToken]`).
- **Sesión:** hay que emitir la identidad en una cookie firmada con `HttpOnly`, `Secure` y `SameSite=Strict`, sobre HTTPS con HSTS.
- **Contextos de salida:** `EncodeForHtml` es correcto para texto HTML y atributos entre comillas. Si algún día se insertan datos en JavaScript, URL o CSS, hay que usar los codificadores específicos de `System.Text.Encodings.Web` (`JavaScriptEncoder`, `UrlEncoder`).
- **Escáner:** analiza línea a línea. No sigue el flujo de datos entre métodos ni las cadenas `$"""…"""` multilínea. Para producción conviene añadir CodeQL o Semgrep en la integración continua.
- **Bloqueo de cuentas:** el bloqueo tras 5 fallos permite que un atacante bloquee cuentas ajenas a propósito. Se puede mitigar con limitación de peticiones por IP y CAPTCHA tras varios fallos.
