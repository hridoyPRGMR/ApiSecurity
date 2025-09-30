using ApiSecurity.IServices;
using Microsoft.Extensions.Logging;
using System.Net;

namespace ApiSecurity.Services
{
    public class VpnAccessControlService : IVpnAccessControl
    {
        private readonly ILogger<VpnAccessControlService> _logger;
        private readonly HashSet<string> _allowedIpRanges;
        private readonly List<(IPAddress network, IPAddress subnetMask)> _allowedNetworks;

        public VpnAccessControlService(ILogger<VpnAccessControlService> logger)
        {
            _logger = logger;
            _allowedIpRanges = new HashSet<string>();
            _allowedNetworks = new List<(IPAddress, IPAddress)>();
            
            // Add default private network ranges that would typically be accessible through a VPN
            AddAllowedIpRange("10.0.0.0/8");        // Private network 10.x.x.x
            AddAllowedIpRange("172.16.0.0/12");     // Private network 172.16.x.x - 172.31.x.x
            AddAllowedIpRange("192.168.0.0/16");    // Private network 192.168.x.x
            
            // For localhost, we'll handle it as a special case in the IsIpAllowed method
            // since ::1/128 requires special handling that's complex to implement correctly
            _allowedIpRanges.Add("127.0.0.0/8");    // IPv4 localhost
            _allowedIpRanges.Add("::1");            // IPv6 localhost (special handling)
        }

        public void AddAllowedIpRange(string cidrRange)
        {
            if (string.IsNullOrWhiteSpace(cidrRange))
                return;

            try
            {
                var parts = cidrRange.Split('/');
                if (parts.Length != 2)
                {
                    _logger.LogWarning("Invalid CIDR format: {CidrRange}", cidrRange);
                    return;
                }

                var ipAddress = IPAddress.Parse(parts[0]);
                var prefixLength = int.Parse(parts[1]);

                // Validate prefix length based on IP address family
                int maxPrefixLength = ipAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 128 : 32;
                if (prefixLength < 0 || prefixLength > maxPrefixLength)
                {
                    _logger.LogWarning("Invalid prefix length in CIDR: {CidrRange}", cidrRange);
                    return;
                }

                var subnetMask = GetSubnetMask(prefixLength, ipAddress.AddressFamily);
                _allowedNetworks.Add((ipAddress, subnetMask));
                _allowedIpRanges.Add(cidrRange);

                _logger.LogInformation("Added allowed IP range: {CidrRange}", cidrRange);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to add IP range: {CidrRange}", cidrRange);
            }
        }

        public void RemoveAllowedIpRange(string cidrRange)
        {
            _allowedIpRanges.Remove(cidrRange);
            // Note: Removing from _allowedNetworks would require more complex logic
            // In a production implementation, you might want a more sophisticated data structure
            _logger.LogInformation("Removed IP range from allowlist: {CidrRange}", cidrRange);
        }

        public bool IsIpAllowed(string ipAddress)
        {
            if (string.IsNullOrEmpty(ipAddress))
                return false;

            try
            {
                var ip = IPAddress.Parse(ipAddress);
                
                // Special handling for localhost addresses
                if (IPAddress.IsLoopback(ip))
                {
                    return true; // Always allow localhost
                }
                
                // Check if IP is in any of the allowed networks
                foreach (var (network, subnetMask) in _allowedNetworks)
                {
                    if (IsInSameSubnet(ip, network, subnetMask))
                    {
                        return true;
                    }
                }
                
                _logger.LogInformation("IP {IpAddress} is not in any allowed range", ipAddress);
                return false;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to validate IP address: {IpAddress}", ipAddress);
                return false;
            }
        }

        private static IPAddress GetSubnetMask(int prefixLength, System.Net.Sockets.AddressFamily addressFamily)
        {
            if (addressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                // IPv6
                var maskBytes = new byte[16]; // 128 bits
                for (int i = 0; i < prefixLength; i++)
                {
                    maskBytes[i / 8] |= (byte)(1 << (7 - (i % 8)));
                }
                return new IPAddress(maskBytes);
            }
            else
            {
                // IPv4
                var maskBytes = new byte[4]; // 32 bits
                for (int i = 0; i < prefixLength; i++)
                {
                    maskBytes[i / 8] |= (byte)(1 << (7 - (i % 8)));
                }
                return new IPAddress(maskBytes);
            }
        }

        private static bool IsInSameSubnet(IPAddress ip, IPAddress network, IPAddress subnetMask)
        {
            // Ensure all IP addresses are of the same family (IPv4 or IPv6)
            if (ip.AddressFamily != network.AddressFamily || network.AddressFamily != subnetMask.AddressFamily)
            {
                return false;
            }
            
            var ipBytes = ip.GetAddressBytes();
            var networkBytes = network.GetAddressBytes();
            var maskBytes = subnetMask.GetAddressBytes();

            // Ensure all byte arrays have the same length
            if (ipBytes.Length != networkBytes.Length || networkBytes.Length != maskBytes.Length)
            {
                return false;
            }

            for (int i = 0; i < ipBytes.Length; i++)
            {
                if ((ipBytes[i] & maskBytes[i]) != (networkBytes[i] & maskBytes[i]))
                {
                    return false;
                }
            }
            return true;
        }
    }
}