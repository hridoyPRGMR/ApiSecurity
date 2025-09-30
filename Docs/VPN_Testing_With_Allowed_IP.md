# Testing VPN Security with Allowed IP Addresses

## Overview

This guide explains how to test the VPN security implementation with allowed IP addresses.

## Testing with Allowed IPs

The VPN security middleware blocks requests from non-allowed IP addresses. To test with an allowed IP:

1. By default, the system allows private network ranges:
   - 10.0.0.0/8 (10.x.x.x)
   - 172.16.0.0/12 (172.16.x.x - 172.31.x.x)
   - 192.168.0.0/16 (192.168.x.x)

2. To test with an allowed IP, you would typically need to configure your testing environment to use an IP from these ranges.

## Simulating Allowed IPs in Development

In a development environment, you can simulate allowed IPs by:

1. **Using localhost** - Depending on your configuration, localhost (127.0.0.1) might be treated as allowed
2. **Adding custom IP ranges** - Programmatically add your test IP ranges

### Adding Custom IP Ranges for Testing

In your Program.cs, you can add custom IP ranges for testing:

```csharp
// After building the app but before running it
var vpnService = app.Services.GetRequiredService<IVpnAccessControl>();
vpnService.AddAllowedIpRange("127.0.0.0/8");  // Allow localhost
```

## Testing from Different IP Ranges

To properly test the VPN security:

1. **Valid IP (should succeed)**:
   ```bash
   # From an IP in the 192.168.1.0/24 range
   curl -H "X-Forwarded-For: 192.168.1.100" http://localhost:5260/api/admin/config
   ```

2. **Invalid IP (should be blocked)**:
   ```bash
   # From a public IP
   curl -H "X-Forwarded-For: 203.0.113.1" http://localhost:5260/api/admin/config
   ```

## Production Considerations

In production:
1. Only trusted VPN IP ranges should be allowed
2. Regularly audit and update allowed IP ranges
3. Combine with other security measures (authentication, etc.)
4. Monitor access logs for unauthorized attempts

## Troubleshooting

If all requests are being blocked:
1. Verify that your IP ranges are correctly configured
2. Check that the middleware is properly registered
3. Ensure that client IP detection is working correctly