using ApiSecurity.IServices;
using Microsoft.Extensions.Caching.Memory;

namespace ApiSecurity.Services
{
    public class IpBlockerService : IIpBlocker
    {
        private readonly IMemoryCache _cache;
        private readonly ILogger<IpBlockerService> _logger;

        public IpBlockerService(IMemoryCache cache, ILogger<IpBlockerService> logger)
        {
            _cache = cache;
            _logger = logger;
        }

        public void BlockIp(string ipAddress, TimeSpan duration)
        {
            _cache.Set(ipAddress, true, duration);
            _logger.LogWarning("Blocked IP {Ip} for {Duration}", ipAddress, duration);
        }

        public bool IsBlocked(string ipAddress)
        {
            return _cache.TryGetValue(ipAddress, out _);
        }
    }
}

