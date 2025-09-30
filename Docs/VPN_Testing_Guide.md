# VPN Security Testing Guide

## Overview

This guide explains how to test the VPN-based access control implementation.

## Prerequisites

- Running API application with VPN security enabled
- Tools for making HTTP requests (curl, Postman, etc.)
- Knowledge of your network's IP addresses

## Test Scenarios

### 1. Valid VPN Access

When accessing the API from an allowed IP range:

```bash
# From an IP in the 192.168.1.0/24 range (simulating VPN access)
curl -H "X-Forwarded-For: 192.168.1.100" http://localhost:5265/api/admin/config
```

Expected response:
```json
{
  "Message": "System configuration data",
  "DatabaseConnectionString": "********",
  "ApiKeys": ["****", "****"],
  "Environment": "Production"
}
```

### 2. Invalid External Access

When accessing the API from a non-allowed IP:

```bash
# From an external IP (simulating public internet access)
curl -H "X-Forwarded-For: 203.0.113.5" http://localhost:5265/api/admin/config
```

Expected response:
```json
{
  "error": "Access denied. This resource is only accessible through approved VPN connections."
}
```

Status code: 403 Forbidden

### 3. Testing Specific IP Ranges

You can test different IP ranges by adding them to the allowed list:

```csharp
// In Program.cs
var vpnService = app.Services.GetRequiredService<IVpnAccessControl>();
vpnService.AddAllowedIpRange("203.0.113.0/24");  // Add your specific range
```

Then test with an IP from that range:
```bash
curl -H "X-Forwarded-For: 203.0.113.50" http://localhost:5265/api/admin/config
```

## Testing with Docker

If running in Docker, you can simulate different IP addresses:

```bash
# Run with specific network settings
docker run --ip 192.168.1.100 your-api-image

# Or use docker-compose with custom networks
```

## Integration with Authentication

For a complete zero-trust implementation, combine VPN access with authentication:

```csharp
[ApiController]
[Route("api/[controller]")]
[VpnProtected]
public class SecureController : ControllerBase
{
    [HttpGet("data")]
    [Authorize]  // Requires both VPN access and authentication
    public IActionResult GetData() 
    {
        // Controller logic here
    }
}
```

## Monitoring and Logging

Check the application logs for VPN access attempts:

```
info: ApiSecurity.Services.VpnAccessControlService[0]
      Access granted for IP 192.168.1.100
      
warn: ApiSecurity.Services.VpnAccessControlService[0]
      Access denied for IP 203.0.113.5 - not in allowed VPN ranges
```

## Troubleshooting

### Issue: All requests are blocked
- Check that your IP ranges are correctly configured
- Verify the middleware is properly registered in the pipeline
- Ensure the client IP is being correctly identified

### Issue: All requests are allowed
- Confirm that the middleware is positioned correctly in the pipeline
- Check that the IP detection logic is working
- Verify that the default private IP ranges are appropriate for your setup

## Production Considerations

1. **IP Spoofing Prevention**: In production, ensure that client IP addresses cannot be easily spoofed
2. **Load Balancer Configuration**: If using load balancers, configure them to preserve real client IPs
3. **IPv6 Support**: The current implementation focuses on IPv4; extend as needed for IPv6 support
4. **Dynamic Range Management**: Consider implementing dynamic IP range updates for changing network topologies