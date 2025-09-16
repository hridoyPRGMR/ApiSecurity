using ApiSecurity.IServices;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;

namespace ApiSecurity.Middlewares
{
    public class IpBlockerMiddleware
    {
        private readonly RequestDelegate _next;
        private readonly IIpBlocker _ipBlocker;

        public IpBlockerMiddleware(RequestDelegate next, IIpBlocker ipBlocker)
        {
            _next = next;
            _ipBlocker = ipBlocker;
        }

        public async Task InvokeAsync(HttpContext context)
        {   
            // read client ip address
            var ipAddress = context.Connection.RemoteIpAddress?.ToString();
           
            if (string.IsNullOrEmpty(ipAddress))
            {
                await _next(context);
                return;
            }

            if (_ipBlocker.IsBlocked(ipAddress))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                context.Response.ContentType = "application/json";
                await context.Response.WriteAsync("{\"error\":\"Your IP has been blocked.\"}");
                return;
            }

            await _next(context);
        }
    }

}
