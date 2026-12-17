# SafeVault

Aplicación de ejemplo (curso de Coursera: *Backend — Seguridad y autenticación*) para gestionar datos confidenciales aplicando prácticas de codificación segura en **.NET 10**.

## Actividades

| # | Tema | Qué incluye |
|---|---|---|
| 1 | Codificación segura | Validación y saneamiento de entradas (`InputValidator`), consultas parametrizadas (`UserRepository`), codificación de salida HTML contra XSS. |
| 2 | Autenticación y autorización | Contraseñas con **bcrypt** (`PasswordHasher`), login con bloqueo tras fallos y sin enumeración de usuarios (`AuthService`), RBAC por rutas (`AccessControl`) y panel de administración protegido (`AdminPanel`). |
| 3 | Auditoría y corrección | Auditoría de seguridad, 4 vulnerabilidades encontradas y corregidas, escáner estático de SQL/XSS. Ver [AUDITORIA_SEGURIDAD.md](AUDITORIA_SEGURIDAD.md). |

## Resumen de la depuración de seguridad

### Vulnerabilidades detectadas

La revisión confirmó que **no había SQL concatenado ni HTML sin codificar**: las 13 consultas usan parámetros y toda salida pasa por `EncodeForHtml`. Aun así se encontraron 4 vulnerabilidades reales:

| ID | Severidad | Vulnerabilidad |
|---|---|---|
| SV-01 | Alta | **Confusión de roles:** `IsInRole` revisaba todas las identidades del usuario, así que una identidad extra con rol `admin` daba acceso a `/admin`. |
| SV-02 | Media | **Suplantación por mayúsculas:** con `alice` registrado, se podía crear `Alice` como otra cuenta. |
| SV-03 | Media | **Entradas sin límite (ReDoS):** unos 2 MB de texto agotaban el tiempo de la expresión regular y lanzaban una excepción sin controlar (error 500). La página de error, además, reflejaba la entrada completa. |
| SV-04 | Media | **Bloqueo evitable:** 12 intentos de contraseña en paralelo esquivaban el bloqueo tras 5 fallos, porque el contador se leía y reescribía desde C#. |

### Correcciones aplicadas

- **SV-01:** roles e id se leen solo de la única identidad emitida por SafeVault (`AccessControl.GetSafeVaultIdentity`).
- **SV-02:** los nombres de usuario se guardan y se buscan en minúsculas. La base de datos lo exige con un `CHECK`, y `database.sql` incluye un script de migración.
- **SV-03:** las entradas de más de 256 caracteres se rechazan antes de evaluar ninguna expresión regular. Si una expresión agota su tiempo, la entrada se trata como maliciosa ("fail closed"), y lo que se refleja en la página de error se recorta.
- **SV-04:** el contador de fallos se incrementa con un único `UPDATE` atómico en la base de datos.

Además, un escáner estático (`SecurityScanner`) revisa el código en cada `dotnet test` en busca de SQL concatenado, HTML sin codificar y funciones peligrosas como `Html.Raw` o `innerHTML`.

### Cómo ayudó Copilot

- **Revisión del código:** recorrió todas las consultas SQL, los puntos donde se genera HTML y el manejo de formularios, y señaló dónde mirar más allá de lo evidente (identidades múltiples, concurrencia, tamaño de las entradas).
- **Confirmar antes de corregir:** escribió primero las pruebas de ataque y las ejecutó contra el código original. 9 fallaron, lo que demostró que cada vulnerabilidad era real y no una suposición.
- **Diagnóstico:** interpretó las trazas de error, por ejemplo la `RegexMatchTimeoutException` de SV-03, y en la Actividad 2 un hash corrupto que hacía fallar a BCrypt.
- **Corrección y verificación:** aplicó los cambios y volvió a ejecutar toda la batería (246 pruebas). Repitió 8 veces la prueba de concurrencia para descartar que fuera inestable.
- **Comprobar las herramientas:** inyectó temporalmente código vulnerable para confirmar que el escáner lo detectaba, y no daba un "todo bien" falso.
- **Documentación:** redactó el informe completo en [AUDITORIA_SEGURIDAD.md](AUDITORIA_SEGURIDAD.md).

El criterio final y la revisión de los cambios siguen siendo responsabilidad del desarrollador: Copilot acelera el análisis, pero cada hallazgo se validó con una prueba reproducible.

## Estructura

```
src/SafeVault/                 Biblioteca de la aplicación
  Security/                    Validación, hash de contraseñas, roles
  Data/                        Acceso a datos (sólo consultas parametrizadas)
  Auth/                        Autenticación y control de acceso
  Admin/                       Panel de administración
  Web/                         Manejador del formulario /submit
Tests/SafeVault.Tests/         Pruebas NUnit (inyección SQL, XSS, auth, RBAC, regresiones)
database.sql                   Esquema MySQL
webform.html, login.html       Formularios con CSP
```

## Ejecutar las pruebas

Requiere el SDK de .NET 10.

```bash
dotnet test
```

Las pruebas usan SQLite en memoria; el repositorio sólo depende de ADO.NET (`DbConnection`), por lo que en producción puede usarse MySQL.
