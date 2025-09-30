# Cross-Site Scripting (XSS) Attack Prevention Guide

⚠️ **EDUCATIONAL PURPOSE ONLY** - These examples are for defensive, educational, and testing use only. Use only on systems you own or have permission to test.

## Overview

Cross-Site Scripting (XSS) is one of the most common web application vulnerabilities. This guide demonstrates:

- **What XSS is and how it works**
- **Types of XSS attacks**
- **Vulnerable examples** (what NOT to do)
- **Safe implementations** (secure practices)
- **Prevention strategies for APIs**
- **Testing payloads** (for defensive testing)

## 🚨 What is XSS?

Cross-Site Scripting (XSS) occurs when an application includes untrusted data in a web page without proper validation or escaping. This allows attackers to execute malicious scripts in victims' browsers.

### How XSS Works

1. **Attacker injects malicious script** into vulnerable input field
2. **Application stores/reflects the script** without proper sanitization
3. **Victim's browser executes the script** when viewing the content
4. **Script runs with victim's privileges** - can steal cookies, session tokens, redirect to malicious sites, etc.

## 🔍 Types of XSS Attacks

### 1. Stored XSS (Persistent)
- Malicious script is **permanently stored** on the server (database, file, etc.)
- **Most dangerous** - affects all users who view the content
- Common in: comments, user profiles, forum posts

### 2. Reflected XSS (Non-Persistent)
- Malicious script is **reflected** off the server (URL parameters, form data)
- Affects only the user who clicks the malicious link
- Common in: search results, error messages

### 3. DOM-Based XSS
- Vulnerability exists in **client-side JavaScript**
- Script modifies DOM environment without server interaction
- Common in: JavaScript frameworks, client-side routing

## 🚨 Vulnerable XSS Examples

### Basic Script Injection

```html
<!-- User input: <script>alert('XSS')</script> -->
<!-- Stored in database and displayed as: -->
<div class="comment">
    <script>alert('XSS')</script>
</div>
```

### HTML Attribute Injection

```html
<!-- User input: " onload="alert('XSS') -->
<!-- Becomes: -->
<img src="image.jpg" alt="" onload="alert('XSS')" />
```

### JavaScript Context Injection

```html
<!-- User input: '; alert('XSS'); // -->
<!-- Becomes: -->
<script>
    var username = ''; alert('XSS'); //';
</script>
```

### Event Handler Injection

```html
<!-- User input: <img src=x onerror=alert('XSS')> -->
<!-- Becomes: -->
<div class="content">
    <img src=x onerror=alert('XSS')>
</div>
```

## 🛡️ XSS Prevention in APIs

### 1. Input Validation and Sanitization

#### Vulnerable API Controller
```csharp
[HttpPost("vulnerable")]
public async Task<IActionResult> PostVulnerable([FromBody] CreateUpdateCommentDto input)
{
    // DANGEROUS: Stores raw HTML/JavaScript
    await _commentRepository.AddAsync(new Comment(input.AuthorId, input.Text));
    return Ok();
}
```

#### Safe API Controller
```csharp
[HttpPost("safe")]
public async Task<IActionResult> PostSafe([FromBody] CreateUpdateCommentDto input)
{
    // Validate input length
    if (string.IsNullOrWhiteSpace(input.Text) || input.Text.Length > 1000)
        return BadRequest("Invalid comment text");

    // HTML sanitization
    _sanitizer.AllowedTags.Clear();
    _sanitizer.AllowedAttributes.Clear();
    var cleaned = _sanitizer.Sanitize(input.Text);

    await _commentRepository.AddAsync(new Comment(input.AuthorId, cleaned));
    return Ok();
}
```

### 2. Content Security Policy (CSP)

```csharp
// In Program.cs or middleware
app.Use(async (context, next) =>
{
    context.Response.Headers.Add("Content-Security-Policy", 
        "default-src 'self'; " +
        "script-src 'self' 'unsafe-inline'; " +
        "style-src 'self' 'unsafe-inline'; " +
        "img-src 'self' data: https:; " +
        "font-src 'self' https:; " +
        "connect-src 'self'; " +
        "frame-ancestors 'none'");
    
    await next();
});
```

### 3. Output Encoding

```csharp
// For JSON API responses, ASP.NET Core automatically encodes
public class SafeApiResponse
{
    public string UserContent { get; set; } // Automatically encoded in JSON
    public string HtmlContent { get; set; } // Should be pre-sanitized
}
```

### 4. Input Validation with Data Annotations

```csharp
public class CreateUpdateCommentDto
{
    [Required]
    [StringLength(50)]
    [RegularExpression(@"^[a-zA-Z0-9-_]+$", ErrorMessage = "Invalid AuthorId format")]
    public string AuthorId { get; set; }

    [Required]
    [StringLength(1000, MinimumLength = 1)]
    public string Text { get; set; }
}
```

## 🔧 HTML Sanitization Libraries

### HtmlSanitizer (AngleSharp-based)

```csharp
private readonly HtmlSanitizer _sanitizer;

public XssDemoController()
{
    _sanitizer = new HtmlSanitizer();
    
    // Configure allowed tags and attributes
    _sanitizer.AllowedTags.Clear();
    _sanitizer.AllowedTags.Add("p");
    _sanitizer.AllowedTags.Add("br");
    _sanitizer.AllowedTags.Add("strong");
    _sanitizer.AllowedTags.Add("em");
    
    _sanitizer.AllowedAttributes.Clear();
    _sanitizer.AllowedAttributes.Add("class");
    
    // Remove dangerous elements
    _sanitizer.RemoveEmptyElements = true;
}

public string SanitizeContent(string input)
{
    return _sanitizer.Sanitize(input);
}
```

### Alternative: Anti-XSS Library

```csharp
using Microsoft.Security.Application;

public string SanitizeWithAntiXss(string input)
{
    // HTML encode
    return Encoder.HtmlEncode(input);
    
    // Or for rich content:
    // return Sanitizer.GetSafeHtmlFragment(input);
}
```

## 🧪 XSS Attack Payloads (For Testing)

### Basic Script Injection
```html
<script>alert('XSS')</script>
<script>console.log('XSS executed')</script>
```

### Event-Based Payloads
```html
<img src=x onerror=alert('XSS')>
<svg onload=alert('XSS')>
<body onload=alert('XSS')>
<input onfocus=alert('XSS') autofocus>
```

### Encoded Payloads
```html
&#60;script&#62;alert('XSS')&#60;/script&#62;
%3Cscript%3Ealert('XSS')%3C/script%3E
```

### Filter Bypass Techniques
```html
<ScRiPt>alert('XSS')</ScRiPt>
<script>alert(String.fromCharCode(88,83,83))</script>
<iframe src=javascript:alert('XSS')>
```

### Data URI Payloads
```html
<img src="data:text/html,<script>alert('XSS')</script>">
```

### CSS-Based XSS
```html
<style>@import'javascript:alert("XSS")';</style>
<div style="background:url(javascript:alert('XSS'))">
```

## 🛡️ XSS Prevention Checklist

### ✅ Input Handling
- [ ] **Validate all input** - Length, format, character allowlists
- [ ] **Sanitize HTML content** - Use libraries like HtmlSanitizer
- [ ] **Never trust user input** - Assume all input is malicious
- [ ] **Use allowlists, not blocklists** - Define what's allowed, not what's forbidden

### ✅ Output Encoding
- [ ] **Context-aware encoding** - HTML, JavaScript, URL, CSS contexts need different encoding
- [ ] **Auto-encoding frameworks** - Use frameworks that encode by default
- [ ] **Escape special characters** - `<`, `>`, `&`, `"`, `'`

### ✅ Content Security Policy
- [ ] **Implement strict CSP** - Prevent inline scripts and unsafe evaluations
- [ ] **Use nonces/hashes** - For legitimate inline scripts
- [ ] **Regular CSP audits** - Monitor and update CSP rules

### ✅ HTTP Security Headers
- [ ] **X-XSS-Protection** - `1; mode=block` (legacy browsers)
- [ ] **X-Content-Type-Options** - `nosniff`
- [ ] **X-Frame-Options** - `DENY` or `SAMEORIGIN`
- [ ] **Referrer-Policy** - Control referrer information

### ✅ Framework-Specific Measures
- [ ] **Use framework protections** - ASP.NET Core auto-encoding
- [ ] **Validate model binding** - Use data annotations
- [ ] **Secure JSON serialization** - Avoid unsafe deserialization

## 🔧 Implementation Examples

### Complete Safe XSS Controller

```csharp
[ApiController]
[Route("api/[controller]")]
public class XssDemoController : ControllerBase
{
    private readonly ICommentRepository _commentRepository;
    private readonly HtmlSanitizer _strictSanitizer;
    private readonly HtmlSanitizer _richTextSanitizer;

    public XssDemoController(ICommentRepository commentRepository)
    {
        _commentRepository = commentRepository;
        
        // Strict sanitizer - removes all HTML
        _strictSanitizer = new HtmlSanitizer();
        _strictSanitizer.AllowedTags.Clear();
        _strictSanitizer.AllowedAttributes.Clear();
        
        // Rich text sanitizer - allows safe formatting
        _richTextSanitizer = new HtmlSanitizer();
        _richTextSanitizer.AllowedTags.Clear();
        _richTextSanitizer.AllowedTags.Add("p");
        _richTextSanitizer.AllowedTags.Add("br");
        _richTextSanitizer.AllowedTags.Add("strong");
        _richTextSanitizer.AllowedTags.Add("em");
        _richTextSanitizer.AllowedTags.Add("u");
        
        _richTextSanitizer.AllowedAttributes.Clear();
        _richTextSanitizer.AllowedAttributes.Add("class");
    }

    [HttpPost("strict")]
    public async Task<IActionResult> PostStrict([FromBody] CreateUpdateCommentDto input)
    {
        if (!ModelState.IsValid)
            return BadRequest(ModelState);

        // Strip all HTML tags
        var cleaned = _strictSanitizer.Sanitize(input.Text);
        
        await _commentRepository.AddAsync(new Comment(input.AuthorId, cleaned));
        return Ok(new { message = "Comment saved safely", cleanedText = cleaned });
    }

    [HttpPost("rich-text")]
    public async Task<IActionResult> PostRichText([FromBody] CreateUpdateCommentDto input)
    {
        if (!ModelState.IsValid)
            return BadRequest(ModelState);

        // Allow safe HTML formatting
        var cleaned = _richTextSanitizer.Sanitize(input.Text);
        
        await _commentRepository.AddAsync(new Comment(input.AuthorId, cleaned));
        return Ok(new { message = "Comment saved safely", cleanedText = cleaned });
    }

    [HttpGet]
    public async Task<IActionResult> GetComments()
    {
        var comments = await _commentRepository.GetAllAsync();
        return Ok(comments);
    }

    [HttpGet("test-payloads")]
    public IActionResult GetTestPayloads()
    {
        var payloads = new[]
        {
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "javascript:alert('XSS')",
            "<iframe src=javascript:alert('XSS')>",
            "<style>@import'javascript:alert(\"XSS\")';</style>"
        };

        var results = payloads.Select(payload => new
        {
            original = payload,
            strictSanitized = _strictSanitizer.Sanitize(payload),
            richTextSanitized = _richTextSanitizer.Sanitize(payload)
        });

        return Ok(results);
    }
}
```

### Security Headers Middleware

```csharp
public class SecurityHeadersMiddleware
{
    private readonly RequestDelegate _next;

    public SecurityHeadersMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        // XSS Protection
        context.Response.Headers.Add("X-XSS-Protection", "1; mode=block");
        context.Response.Headers.Add("X-Content-Type-Options", "nosniff");
        context.Response.Headers.Add("X-Frame-Options", "DENY");
        context.Response.Headers.Add("Referrer-Policy", "strict-origin-when-cross-origin");
        
        // Content Security Policy
        context.Response.Headers.Add("Content-Security-Policy", 
            "default-src 'self'; " +
            "script-src 'self'; " +
            "style-src 'self' 'unsafe-inline'; " +
            "img-src 'self' data: https:; " +
            "font-src 'self' https:; " +
            "connect-src 'self'; " +
            "frame-ancestors 'none'; " +
            "base-uri 'self'; " +
            "form-action 'self'");

        await _next(context);
    }
}
```

## 🧪 Testing Your XSS Defenses

### Manual Testing Steps

1. **Basic Script Injection**
   ```bash
   curl -X POST "https://localhost:5001/api/xssdemo/vulnerable" \
   -H "Content-Type: application/json" \
   -d '{"authorId":"test","text":"<script>alert(\"XSS\")</script>"}'
   ```

2. **Event Handler Injection**
   ```bash
   curl -X POST "https://localhost:5001/api/xssdemo/vulnerable" \
   -H "Content-Type: application/json" \
   -d '{"authorId":"test","text":"<img src=x onerror=alert(\"XSS\")>"}'
   ```

3. **Test Sanitization**
   ```bash
   curl -X GET "https://localhost:5001/api/xssdemo/test-payloads"
   ```

### Automated Testing with Tools

1. **OWASP ZAP** - Automated XSS scanning
2. **Burp Suite** - Professional web security testing
3. **XSSHunter** - Blind XSS detection
4. **Browser Developer Tools** - Manual payload testing

## 📚 Additional Resources

- [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [Content Security Policy (CSP) Guide](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP)
- [HtmlSanitizer Documentation](https://github.com/mganss/HtmlSanitizer)
- [ASP.NET Core Security Best Practices](https://docs.microsoft.com/en-us/aspnet/core/security/)

## ⚠️ Legal Disclaimer

These examples are provided for educational and defensive testing purposes only. Only use these techniques on systems you own or have explicit permission to test. Unauthorized testing of web applications is illegal and unethical.

Always ensure you have proper authorization before conducting any security testing.