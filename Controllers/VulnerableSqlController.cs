using Microsoft.AspNetCore.Mvc;
using ApiSecurity.Dtos;
using Npgsql;
using System.Data;

namespace ApiSecurity.Controllers
{
    /// <summary>
    /// ⚠️ VULNERABLE SQL INJECTION EXAMPLES - FOR EDUCATIONAL PURPOSES ONLY
    /// 
    /// This controller demonstrates SQL injection vulnerabilities.
    /// DO NOT use these patterns in production code!
    /// 
    /// Attack Examples:
    /// 1. /api/vulnerable-sql/user?username=admin' OR '1'='1' --
    /// 2. /api/vulnerable-sql/user?username='; DROP TABLE Users; --
    /// 3. /api/vulnerable-sql/search?query=' UNION SELECT id, username, email FROM Users --
    /// </summary>
    [ApiController]
    [Route("api/vulnerable-sql")]
    public class VulnerableSqlController : ControllerBase
    {
        private readonly IConfiguration _configuration;
        private readonly ILogger<VulnerableSqlController> _logger;

        public VulnerableSqlController(IConfiguration configuration, ILogger<VulnerableSqlController> logger)
        {
            _configuration = configuration;
            _logger = logger;
        }

        private string GetConnectionString() => _configuration.GetConnectionString("DefaultConnection")!;

        /// <summary>
        /// VULNERABLE: String concatenation in WHERE clause
        /// Attack: /api/vulnerable-sql/user?username=admin' OR '1'='1' --
        /// </summary>
        [HttpGet("user")]
        public async Task<IActionResult> GetUser(string username)
        {
            if (string.IsNullOrEmpty(username))
                return BadRequest("Username is required");

            try
            {
                await using var connection = new NpgsqlConnection(GetConnectionString());
                await connection.OpenAsync();

                // DANGEROUS: Direct string concatenation - NEVER DO THIS!
                var sql = $"SELECT \"Id\", \"Username\", \"Email\", \"Role\" FROM \"Users\" WHERE \"Username\" = '{username}'";
                
                _logger.LogWarning("VULNERABLE QUERY: {Query}", sql);

                await using var command = new NpgsqlCommand(sql, connection);
                await using var reader = await command.ExecuteReaderAsync();

                var users = new List<UserDto>();
                while (await reader.ReadAsync())
                {
                    users.Add(new UserDto(
                        reader.GetString("Id"),
                        reader.GetString("Username"),
                        reader.GetString("Email"),
                        reader.GetString("Role")
                    ));
                }

                return Ok(new { 
                    Message = "Found users (this could be all users with injection!)", 
                    Users = users,
                    ExecutedQuery = sql 
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Database error in vulnerable endpoint");
                return StatusCode(500, new { 
                    Message = "Database error", 
                    Error = ex.Message,
                    Hint = "This error might reveal database structure to attackers!"
                });
            }
        }

        /// <summary>
        /// VULNERABLE: String concatenation in LIKE clause
        /// Attack: /api/vulnerable-sql/search?query=' UNION SELECT "Id", "Username", "Email", "Role" FROM "Users" --
        /// </summary>
        [HttpGet("search")]
        public async Task<IActionResult> SearchUsers(string query)
        {
            if (string.IsNullOrEmpty(query))
                return BadRequest("Search query is required");

            try
            {
                await using var connection = new NpgsqlConnection(GetConnectionString());
                await connection.OpenAsync();

                // DANGEROUS: String concatenation in LIKE - NEVER DO THIS!
                var sql = $"SELECT \"Id\", \"Username\", \"Email\", \"Role\" FROM \"Users\" WHERE \"Username\" LIKE '%{query}%' OR \"Email\" LIKE '%{query}%'";
                
                _logger.LogWarning("VULNERABLE SEARCH QUERY: {Query}", sql);

                await using var command = new NpgsqlCommand(sql, connection);
                await using var reader = await command.ExecuteReaderAsync();

                var users = new List<UserDto>();
                while (await reader.ReadAsync())
                {
                    users.Add(new UserDto(
                        reader.GetString("Id"),
                        reader.GetString("Username"),
                        reader.GetString("Email"),
                        reader.GetString("Role")
                    ));
                }

                return Ok(new { 
                    Message = "Search results (could include unauthorized data!)", 
                    Users = users,
                    ExecutedQuery = sql 
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Database error in vulnerable search endpoint");
                return StatusCode(500, new { 
                    Message = "Database error", 
                    Error = ex.Message 
                });
            }
        }

        /// <summary>
        /// VULNERABLE: Dynamic ORDER BY clause
        /// Attack: /api/vulnerable-sql/users-sorted?sortBy=1; DROP TABLE Users; --
        /// </summary>
        [HttpGet("users-sorted")]
        public async Task<IActionResult> GetUsersSorted(string sortBy = "Username")
        {
            try
            {
                await using var connection = new NpgsqlConnection(GetConnectionString());
                await connection.OpenAsync();

                // DANGEROUS: Dynamic ORDER BY - NEVER DO THIS!
                var sql = $"SELECT \"Id\", \"Username\", \"Email\", \"Role\" FROM \"Users\" ORDER BY \"{sortBy}\"";
                
                _logger.LogWarning("VULNERABLE SORT QUERY: {Query}", sql);

                await using var command = new NpgsqlCommand(sql, connection);
                await using var reader = await command.ExecuteReaderAsync();

                var users = new List<UserDto>();
                while (await reader.ReadAsync())
                {
                    users.Add(new UserDto(
                        reader.GetString("Id"),
                        reader.GetString("Username"),
                        reader.GetString("Email"),
                        reader.GetString("Role")
                    ));
                }

                return Ok(new { 
                    Message = "Sorted users", 
                    Users = users,
                    ExecutedQuery = sql 
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Database error in vulnerable sort endpoint");
                return StatusCode(500, new { 
                    Message = "Database error", 
                    Error = ex.Message 
                });
            }
        }

        /// <summary>
        /// Get attack examples for testing
        /// </summary>
        [HttpGet("attack-examples")]
        public IActionResult GetAttackExamples()
        {
            return Ok(new
            {
                Message = "⚠️ SQL Injection Attack Examples - Use only for defensive testing!",
                Examples = new[]
                {
                    new { 
                        Attack = "Basic OR injection", 
                        Payload = "admin' OR '1'='1' --",
                        Endpoint = "/api/vulnerable-sql/user?username=admin' OR '1'='1' --",
                        Impact = "Returns all users instead of just 'admin'"
                    },
                    new { 
                        Attack = "Union-based injection", 
                        Payload = "' UNION SELECT \"Id\", \"Username\", \"Email\", \"Role\" FROM \"Users\" --",
                        Endpoint = "/api/vulnerable-sql/search?query=' UNION SELECT \"Id\", \"Username\", \"Email\", \"Role\" FROM \"Users\" --",
                        Impact = "Extracts all user data"
                    },
                    new { 
                        Attack = "Time-based blind injection", 
                        Payload = "'; SELECT pg_sleep(5); --",
                        Endpoint = "/api/vulnerable-sql/user?username='; SELECT pg_sleep(5); --",
                        Impact = "Causes 5-second delay, confirms injection"
                    },
                    new { 
                        Attack = "Error-based injection", 
                        Payload = "' AND (SELECT COUNT(*) FROM information_schema.tables)>0 --",
                        Endpoint = "/api/vulnerable-sql/user?username=' AND (SELECT COUNT(*) FROM information_schema.tables)>0 --",
                        Impact = "May reveal database schema information"
                    }
                }
            });
        }
    }
}