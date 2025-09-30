using ApiSecurity.IServices;
using Microsoft.Extensions.Logging;

namespace ApiSecurity.Middlewares
{
    public class VpnAccessMiddleware
    {
        private readonly RequestDelegate _next;
        private readonly IVpnAccessControl _vpnAccessControl;
        private readonly ILogger<VpnAccessMiddleware> _logger;

        public VpnAccessMiddleware(RequestDelegate next, IVpnAccessControl vpnAccessControl, ILogger<VpnAccessMiddleware> logger)
        {
            _next = next;
            _vpnAccessControl = vpnAccessControl;
            _logger = logger;
        }

        public async Task InvokeAsync(HttpContext context)
        {
            // Get client IP address
            var ipAddress = context.Connection.RemoteIpAddress?.ToString();
            
            // For debugging - log the IP address being checked
            _logger.LogInformation("Checking IP address: {IpAddress}", ipAddress ?? "null");

            // In development, also check X-Forwarded-For header for testing
            if (context.Request.Headers.TryGetValue("X-Forwarded-For", out var forwardedFor) && 
                !string.IsNullOrEmpty(forwardedFor))
            {
                // Use the first IP in the forwarded-for header
                ipAddress = forwardedFor.ToString().Split(',')[0].Trim();
                _logger.LogInformation("Using forwarded IP address: {IpAddress}", ipAddress);
            }
            else if (string.IsNullOrEmpty(ipAddress))
            {
                _logger.LogWarning("Could not determine client IP address");
                await _next(context);
                return;
            }

            // If we can't determine the IP, allow the request (in production, you might want to block)
            if (string.IsNullOrEmpty(ipAddress))
            {
                _logger.LogWarning("Could not determine client IP address");
                await _next(context);
                return;
            }

            // Check if IP is allowed based on VPN/trusted network rules
            if (!_vpnAccessControl.IsIpAllowed(ipAddress))
            {
                _logger.LogWarning("Access denied for IP {IpAddress} - not in allowed VPN ranges", ipAddress);
                
                // Return 403 Forbidden
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                context.Response.ContentType = "application/json";
                await context.Response.WriteAsync("{\"error\":\"Access denied. API is only accessible through approved VPN connections.\"}");
                return;
            }

            _logger.LogInformation("Access granted for IP {IpAddress}", ipAddress);
            await _next(context);
        }
    }
}