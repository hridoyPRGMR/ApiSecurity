using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using ApiSecurity.IServices;

namespace ApiSecurity.Attributes
{
    /// <summary>
    /// Attribute that requires requests to come from VPN/trusted networks
    /// </summary>
    public class VpnProtectedAttribute : ActionFilterAttribute
    {
        public override void OnActionExecuting(ActionExecutingContext context)
        {
            var vpnAccessControl = context.HttpContext.RequestServices.GetService(typeof(IVpnAccessControl)) as IVpnAccessControl;
            
            if (vpnAccessControl == null)
            {
                context.Result = new StatusCodeResult(StatusCodes.Status500InternalServerError);
                return;
            }

            var ipAddress = context.HttpContext.Connection.RemoteIpAddress?.ToString();

            if (string.IsNullOrEmpty(ipAddress) || !vpnAccessControl.IsIpAllowed(ipAddress))
            {
                context.Result = new ObjectResult(new { 
                    error = "Access denied. This resource is only accessible through approved VPN connections." 
                })
                {
                    StatusCode = StatusCodes.Status403Forbidden
                };
                return;
            }

            base.OnActionExecuting(context);
        }
    }
}