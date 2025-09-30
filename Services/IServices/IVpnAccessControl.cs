namespace ApiSecurity.IServices
{
    public interface IVpnAccessControl
    {
        /// <summary>
        /// Checks if an IP address is allowed based on VPN/trusted network rules
        /// </summary>
        /// <param name="ipAddress">The IP address to check</param>
        /// <returns>True if the IP is allowed, false otherwise</returns>
        bool IsIpAllowed(string ipAddress);
        
        /// <summary>
        /// Adds an IP range to the allowlist
        /// </summary>
        /// <param name="cidrRange">CIDR notation IP range (e.g., "192.168.1.0/24")</param>
        void AddAllowedIpRange(string cidrRange);
        
        /// <summary>
        /// Removes an IP range from the allowlist
        /// </summary>
        /// <param name="cidrRange">CIDR notation IP range to remove</param>
        void RemoveAllowedIpRange(string cidrRange);
    }
}