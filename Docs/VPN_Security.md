# VPN-Based API Security

## Overview

This document explains how to implement and configure VPN-based access control for your APIs. By restricting API access to only trusted networks (typically accessed through a VPN), you can significantly reduce the attack surface of sensitive internal APIs.

## What It Is

VPN-based security places sensitive/internal APIs behind a virtual private network or private network, preventing public exposure and reducing risk.

## How It Works

The implementation consists of:

1. **VpnAccessControlService** - Manages allowed IP ranges that represent your VPN/trusted networks
2. **VpnAccessMiddleware** - Intercepts requests and validates the client IP against allowed ranges
3. **IVpnAccessControl Interface** - Defines the contract for VPN access control operations

## Configuration

By default, the service allows these private network ranges:
- `10.0.0.0/8` (10.x.x.x)
- `172.16.0.0/12` (172.16.x.x - 172.31.x.x)
- `192.168.0.0/16` (192.168.x.x)

These are typical ranges used in corporate VPNs and private networks.

## Customizing Allowed Ranges

You can customize the allowed IP ranges programmatically:

```csharp
// In Program.cs or wherever you configure services
var vpnService = app.Services.GetRequiredService<IVpnAccessControl>();

// Add specific IP ranges for your organization's VPN
vpnService.AddAllowedIpRange("203.0.113.0/24");  // Your company's public VPN range
vpnService.AddAllowedIpRange("198.51.100.0/24"); // Another office network
```

## Zero Trust Principles

To implement zero-trust security with VPN:

1. Combine VPN access control with authentication
2. Require device certificates or MFA for VPN access
3. Implement IP allowlisting in addition to VPN controls
4. Regularly audit and rotate VPN credentials

## Testing

To test the VPN security:

1. Access the API from within the allowed IP ranges (should succeed)
2. Access the API from external IPs (should return 403 Forbidden)

Example response for blocked requests:
```json
{
  "error": "Access denied. API is only accessible through approved VPN connections."
}
```

## Applying VPN Security to Specific Controllers

There are two ways to apply VPN security to specific controllers:

1. **Global Middleware Approach**: Applies to all requests (as configured in Program.cs)
2. **Attribute-Based Approach**: Apply to specific controllers or actions using the [VpnProtected] attribute

### Global Middleware

The VPN middleware is applied globally in Program.cs:

```csharp
app.UseMiddleware<VpnAccessMiddleware>();
```

### Attribute-Based Protection

For more granular control, you can apply VPN protection to specific controllers or actions:

```csharp
[ApiController]
[Route("api/[controller]")]
[VpnProtected]  // Custom attribute for VPN protection
public class AdminController : ControllerBase
{
    // All actions in this controller require VPN access
    
    [HttpGet("config")]
    public IActionResult GetConfig() { ... }
    
    // You can also apply to specific actions
    [VpnProtected]
    [HttpGet("sensitive-data")]
    public IActionResult GetSensitiveData() { ... }
}
```

The attribute-based approach gives you more flexibility when you want to mix public and VPN-protected endpoints in the same application.

## Security Recommendations

1. **Layer Security**: Use VPN access control as one layer among many (authentication, authorization, rate limiting, etc.)

2. **Monitor Access**: Log all VPN access attempts for security monitoring

3. **Regular Updates**: Update allowed IP ranges when your network topology changes

4. **Fail Secure**: Configure the system to deny access by default if there are any issues determining the client IP

5. **Combine with Other Controls**: Use in conjunction with IP allowlisting for additional security