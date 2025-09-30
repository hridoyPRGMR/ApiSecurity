using System.Text.Json;

namespace ApiSecurity.Middlewares
{
    /// <summary>
    /// Middleware to add comprehensive security headers for XSS protection
    /// </summary>
    public class XssProtectionMiddleware
    {
        private readonly RequestDelegate _next;
        private readonly ILogger<XssProtectionMiddleware> _logger;

        public XssProtectionMiddleware(RequestDelegate next, ILogger<XssProtectionMiddleware> logger)
        {
            _next = next;
            _logger = logger;
        }

        public async Task InvokeAsync(HttpContext context)
        {
            // Add security headers before processing the request
            AddSecurityHeaders(context);

            // Optional: Log potentially dangerous requests for monitoring
            await LogSuspiciousRequests(context);

            await _next(context);

            // Optional: Additional response processing
            await ProcessResponse(context);
        }

        private void AddSecurityHeaders(HttpContext context)
        {
            var response = context.Response;

            // Prevent XSS attacks
            response.Headers["X-XSS-Protection"] = "1; mode=block";
            
            // Prevent MIME type sniffing
            response.Headers["X-Content-Type-Options"] = "nosniff";
            
            // Prevent clickjacking
            response.Headers["X-Frame-Options"] = "DENY";
            
            // Control referrer information
            response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
            
            // Content Security Policy - the most important XSS protection
            var cspPolicy = BuildContentSecurityPolicy();
            response.Headers["Content-Security-Policy"] = cspPolicy;
            
            // Additional permissions policy
            response.Headers["Permissions-Policy"] = 
                "geolocation=(), microphone=(), camera=(), payment=(), usb=()";
            
            // Strict Transport Security (if HTTPS)
            if (context.Request.IsHttps)
            {
                response.Headers["Strict-Transport-Security"] = 
                    "max-age=31536000; includeSubDomains; preload";
            }

            _logger.LogDebug("Security headers added to response for {Path}", context.Request.Path);
        }

        private string BuildContentSecurityPolicy()
        {
            // Build a strict CSP policy
            var policies = new Dictionary<string, string>
            {
                ["default-src"] = "'self'",
                ["script-src"] = "'self' 'unsafe-inline'", // Note: 'unsafe-inline' should be avoided in production
                ["style-src"] = "'self' 'unsafe-inline'",
                ["img-src"] = "'self' data: https:",
                ["font-src"] = "'self' https:",
                ["connect-src"] = "'self'",
                ["frame-ancestors"] = "'none'",
                ["base-uri"] = "'self'",
                ["form-action"] = "'self'",
                ["object-src"] = "'none'",
                ["media-src"] = "'self'",
                ["worker-src"] = "'self'",
                ["manifest-src"] = "'self'"
            };

            return string.Join("; ", policies.Select(kvp => $"{kvp.Key} {kvp.Value}"));
        }

        private async Task LogSuspiciousRequests(HttpContext context)
        {
            // Check for potential XSS patterns in request
            var suspiciousPatterns = new[]
            {
                "<script",
                "javascript:",
                "onload=",
                "onerror=",
                "onclick=",
                "eval(",
                "document.cookie",
                "document.write"
            };

            var requestBody = string.Empty;
            var queryString = context.Request.QueryString.ToString();

            // Read request body for POST/PUT requests
            if (context.Request.Method == "POST" || context.Request.Method == "PUT")
            {
                context.Request.EnableBuffering();
                using var reader = new StreamReader(context.Request.Body, leaveOpen: true);
                requestBody = await reader.ReadToEndAsync();
                context.Request.Body.Position = 0;
            }

            // Check for suspicious patterns
            var combinedContent = $"{queryString} {requestBody}".ToLowerInvariant();
            var foundPatterns = suspiciousPatterns.Where(pattern => 
                combinedContent.Contains(pattern.ToLowerInvariant())).ToList();

            if (foundPatterns.Any())
            {
                _logger.LogWarning("Suspicious XSS patterns detected in request to {Path} from {IP}. Patterns: {Patterns}",
                    context.Request.Path,
                    context.Connection.RemoteIpAddress,
                    string.Join(", ", foundPatterns));
            }
        }

        private async Task ProcessResponse(HttpContext context)
        {
            // Optional: Additional response processing
            // For example, you could add response validation here
            
            if (context.Response.ContentType?.Contains("application/json") == true)
            {
                _logger.LogDebug("JSON response processed with XSS protection headers");
            }

            await Task.CompletedTask;
        }
    }

    /// <summary>
    /// Extension method to easily add XSS protection middleware
    /// </summary>
    public static class XssProtectionMiddlewareExtensions
    {
        public static IApplicationBuilder UseXssProtection(this IApplicationBuilder builder)
        {
            return builder.UseMiddleware<XssProtectionMiddleware>();
        }
    }
}