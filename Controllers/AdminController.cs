using ApiSecurity.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace ApiSecurity.Controllers
{
    /// <summary>
    /// Example controller demonstrating VPN-protected administrative APIs
    /// These endpoints should only be accessible through approved VPN connections
    /// </summary>
    [ApiController]
    [Route("api/[controller]")]
    [VpnProtected]
    public class AdminController : ControllerBase
    {
        /// <summary>
        /// Gets system configuration - only accessible through VPN
        /// </summary>
        [HttpGet("config")]
        public IActionResult GetConfig()
        {
            return Ok(new
            {
                Message = "System configuration data",
                DatabaseConnectionString = "********", // This would be masked in a real implementation
                ApiKeys = new[] { "****", "****" }, // Masked API keys
                Environment = "Production"
            });
        }

        /// <summary>
        /// Gets system health information - only accessible through VPN
        /// </summary>
        [HttpGet("health")]
        public IActionResult GetHealth()
        {
            return Ok(new
            {
                Status = "Healthy",
                Uptime = TimeSpan.FromHours(42),
                MemoryUsage = "45%",
                CpuUsage = "12%"
            });
        }

        /// <summary>
        /// Performs a system backup - only accessible through VPN
        /// </summary>
        [HttpPost("backup")]
        public IActionResult CreateBackup()
        {
            // In a real implementation, this would trigger a backup process
            return Ok(new
            {
                Message = "Backup initiated successfully",
                BackupId = Guid.NewGuid(),
                EstimatedCompletion = DateTime.UtcNow.AddMinutes(30)
            });
        }

        /// <summary>
        /// Gets user activity logs - only accessible through VPN
        /// </summary>
        [HttpGet("logs")]
        public IActionResult GetUserActivityLogs()
        {
            // In a real implementation, this would retrieve actual logs
            return Ok(new
            {
                Message = "User activity logs",
                Logs = new[]
                {
                    new { User = "admin", Action = "Login", Timestamp = DateTime.UtcNow.AddHours(-1) },
                    new { User = "user1", Action = "DataAccess", Timestamp = DateTime.UtcNow.AddMinutes(-30) },
                    new { User = "admin", Action = "ConfigChange", Timestamp = DateTime.UtcNow.AddMinutes(-15) }
                }
            });
        }
    }
}