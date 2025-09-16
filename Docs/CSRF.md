**Practical, runnable examples** that show how CSRF works in ASP.NET Core and several safe ways to prevent it.

Menu:

1. A **vulnerable scenario** (cookie auth + POST action) so you can see how CSRF happens.
2. Safe, recommended approaches:

   * Built-in **anti-forgery tokens** for server-rendered apps (Razor/MVC).
   * For SPAs/APIs: **antiforgery token + header**, or **double-submit cookie** pattern, or prefer **Bearer tokens (Authorization header)**.
3. Minimal code you can drop into a .NET 7+ Web app (Program.cs + controllers + short JS examples).
4. A short checklist of best practices.

---

# CSRF overview (short)

CSRF (Cross-Site Request Forgery) tricks a logged-in user’s browser into sending requests to your site (because browsers automatically include cookies). Prevent it by ensuring requests performing state-changing actions include a value the attacker cannot guess or set (anti-forgery token, custom header, or requiring credentials not auto-sent by browsers).

---

# 1 Vulnerable example (cookie auth + POST)

If you authenticate a user using cookies, a simple POST endpoint that changes server state is vulnerable:

```csharp
// VulnerableController.cs
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api/vulnerable")]
public class VulnerableController : ControllerBase
{
    // POST /api/vulnerable/transfer
    [HttpPost("transfer")]
    public IActionResult Transfer([FromForm] string toAccount, [FromForm] decimal amount)
    {
        // Performs state-changing action using cookie-based auth (User is authenticated via cookie)
        // No anti-CSRF checks -> vulnerable
        return Ok(new { Status = "Transferred", To = toAccount, Amount = amount });
    }
}
```

An attacker can host a page that auto-submits a form to `https://yourbank.com/api/vulnerable/transfer` and the victim’s browser will include the auth cookie — request succeeds.

---

# 2 Built-in Anti-forgery for MVC / Razor (recommended for server-rendered pages)

ASP.NET Core has `IAntiforgery` and the `ValidateAntiForgeryToken` attribute for Razor/MVC forms.

## Program.cs (minimal)

```csharp
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllersWithViews();
var app = builder.Build();
app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.MapDefaultControllerRoute();
app.Run();
```

## Razor view (form)

```html
@using Microsoft.AspNetCore.Antiforgery
@inject IAntiforgery AntiForgery

<form asp-controller="Safe" asp-action="Transfer" method="post">
    @Html.AntiForgeryToken()
    <input name="toAccount" />
    <input name="amount" />
    <button type="submit">Transfer</button>
</form>
```

## Controller

```csharp
using Microsoft.AspNetCore.Mvc;

[Route("[controller]")]
public class SafeController : Controller
{
    [HttpPost("transfer")]
    [ValidateAntiForgeryToken] // enforce token check
    public IActionResult Transfer(string toAccount, decimal amount)
    {
        // safe: request must include valid antiforgery token
        return Ok(new { Status = "Transferred", To = toAccount, Amount = amount });
    }
}
```

**How it works:** `@Html.AntiForgeryToken()` outputs a hidden form field and sets a cookie. `ValidateAntiForgeryToken` verifies both values match and were issued by server.

---

# 3 APIs + SPAs: Antiforgery token via cookie + custom header (recommended for cookie-auth APIs)

For SPAs using cookie authentication, browsers still send cookies automatically. Use `IAntiforgery` to issue tokens and require the SPA to send token in a header (browsers won't automatically add this header from another site).

## Program.cs (register antiforgery options)

```csharp
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();

// Configure antiforgery to use header "X-XSRF-TOKEN"
builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-XSRF-TOKEN";
    // Optionally change Cookie name
    options.Cookie.Name = "XSRF-TOKEN";
    options.Cookie.SameSite = SameSiteMode.Strict; // or Lax depending on your UX
});

var app = builder.Build();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.Run();
```

## Controller: issue token and require validation

```csharp
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("api/antiforgery")]
public class AntiforgeryController : ControllerBase
{
    private readonly IAntiforgery _antiforgery;

    public AntiforgeryController(IAntiforgery antiforgery) => _antiforgery = antiforgery;

    // Call this once on app load (SPA will fetch it)
    [HttpGet("token")]
    public IActionResult GetToken()
    {
        var tokens = _antiforgery.GetAndStoreTokens(HttpContext);
        // returns the token value to the SPA (also sets cookie)
        return Ok(new { token = tokens.RequestToken });
    }

    // Example protected endpoint
    [HttpPost("transfer")]
    [ValidateAntiForgeryToken]
    public IActionResult Transfer([FromBody] TransferModel req)
    {
        return Ok(new { Status = "Transferred", To = req.ToAccount, Amount = req.Amount });
    }
}

public record TransferModel(string ToAccount, decimal Amount);
```

## SPA JavaScript (fetch the token and send it in header)

```javascript
// on app startup
async function fetchToken() {
  const r = await fetch('/api/antiforgery/token', { credentials: 'include' });
  const data = await r.json();
  // The server also sets a cookie XSRF-TOKEN; data.token contains the same token
  window.csrfToken = data.token;
}

// later when making a POST
async function transfer(to, amount) {
  await fetch('/api/antiforgery/transfer', {
    method: 'POST',
    credentials: 'include', // important so cookie auth is sent
    headers: {
      'Content-Type': 'application/json',
      'X-XSRF-TOKEN': window.csrfToken // custom header with token
    },
    body: JSON.stringify({ toAccount: to, amount })
  });
}
```

**Why this is safe:** An attacker site cannot read the token cookie (if you set it `HttpOnly=false` for double-submit or provide token via XHR) and cannot set the `X-XSRF-TOKEN` header for cross-origin requests (browsers block custom headers unless CORS allows and attacker cannot read token).

---

# 4 Double-submit cookie pattern (alternative for APIs)

1. Server sets a cookie `XSRF-TOKEN` containing a random token (NOT HttpOnly).
2. SPA reads the cookie and sends it as a header `X-XSRF-TOKEN` on each state-changing request.
3. Server verifies header value equals cookie value.

## Example middleware to validate double-submit cookie

```csharp
// DoubleSubmitMiddleware.cs
public class DoubleSubmitMiddleware
{
    private readonly RequestDelegate _next;
    public DoubleSubmitMiddleware(RequestDelegate next) => _next = next;

    public async Task InvokeAsync(HttpContext ctx)
    {
        // Only validate for unsafe methods
        if (HttpMethods.IsPost(ctx.Request.Method) ||
            HttpMethods.IsPut(ctx.Request.Method) ||
            HttpMethods.IsDelete(ctx.Request.Method))
        {
            var cookie = ctx.Request.Cookies["XSRF-TOKEN"];
            ctx.Request.Headers.TryGetValue("X-XSRF-TOKEN", out var headerVal);

            if (string.IsNullOrEmpty(cookie) || headerVal.Count == 0 || cookie != headerVal)
            {
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                await ctx.Response.WriteAsync("CSRF token missing or invalid.");
                return;
            }
        }

        await _next(ctx);
    }
}
```

**Important:** The cookie must be readable by JavaScript (so not HttpOnly). To mitigate theft from XSS, you still need to prevent XSS (Content Security Policy, input sanitization). This pattern is okay when combined with strong XSS protections.

---

# 5 Prefer Bearer tokens for APIs (best for many SPAs)

If your API requires clients to send `Authorization: Bearer <token>` (JWT or opaque token), browsers will not send these automatically for cross-site requests — attacker cannot cause the victim’s browser to add a valid `Authorization` header. Thus CSRF is avoided.

Example: for SPA, store token in memory or secure storage and attach to `Authorization` header on each request. Do NOT store long-lived tokens in accessible cookies if you want CSRF protection.

---

# 6 SameSite cookie + other hardening

* Set authentication cookies to `SameSite=Lax` or `SameSite=Strict` to reduce cross-site requests. (Lax allows some top-level navigations.)
* Use `Secure` and `HttpOnly` flags appropriately. Note: `HttpOnly` prevents JavaScript from reading cookie (so double-submit cookie can't be HttpOnly).
* Require re-authentication for critical operations.

## Cookie options example

```csharp
builder.Services.ConfigureApplicationCookie(options =>
{
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.HttpOnly = true; // if you use headers for CSRF token, keep auth cookie HttpOnly
    options.Cookie.SameSite = SameSiteMode.Lax;
});
```

---

# 7 Quick demo: full small Program.cs for SPA + antiforgery

```csharp
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();

builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-XSRF-TOKEN";
    options.Cookie.Name = "XSRF-TOKEN";
    options.Cookie.SameSite = SameSiteMode.Strict;
});

var app = builder.Build();

app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/api/antiforgery/token", (IAntiforgery af, HttpContext ctx) =>
{
    var tokens = af.GetAndStoreTokens(ctx);
    return Results.Json(new { token = tokens.RequestToken });
});

app.MapPost("/api/antiforgery/transfer", [Microsoft.AspNetCore.Mvc.ValidateAntiForgeryToken] (TransferModel model) =>
{
    return Results.Ok(new { Status = "Transferred", model.ToAccount, model.Amount });
});

app.Run();

public record TransferModel(string ToAccount, decimal Amount);
```

Client-side: fetch `/api/antiforgery/token` on app startup, store token, include in `X-XSRF-TOKEN` header for POST/PUT/DELETE.

---

# 8 CSRF Prevention Checklist

* For server-rendered apps: use `ValidateAntiForgeryToken` + `@Html.AntiForgeryToken()`.
* For cookie-authenticated SPA + API: use `IAntiforgery` to issue token and require token in custom header, or use double-submit cookie pattern.
* For APIs used by SPAs/mobile apps: prefer `Authorization: Bearer` tokens (not cookies).
* Set cookies with `SameSite`, `Secure`, and `HttpOnly` as appropriate.
* Protect against XSS (CSP, output encoding); XSS makes CSRF tokens stealable if tokens are accessible.
* Rate-limit endpoints to reduce automated abuse.
* Re-authenticate or require MFA for high-value actions.

---

If you want, I can:

* give you a **single minimal GitHub-ready sample project** that demonstrates the token issuance + SPA fetch flow, or
* show how to **test CSRF** with an HTML attack page that demonstrates the vulnerability (for defensive testing only).

Which would you like next?
