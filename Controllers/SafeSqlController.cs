using Microsoft.AspNetCore.Mvc;
using ApiSecurity.Dtos;
using Npgsql;
using Microsoft.EntityFrameworkCore;
using System.ComponentModel.DataAnnotations;

namespace ApiSecurity.Controllers
{
    /// <summary>
    /// ✅ SAFE SQL INJECTION PREVENTION EXAMPLES
    /// 
    /// This controller demonstrates secure SQL practices:
    /// - Parameterized queries
    /// - Input validation
    /// - Allowlist validation for dynamic elements
    /// - Entity Framework Core usage
    /// - Proper error handling
    /// </summary>
    [ApiController]
    [Route("api/safe-sql")]
    public class SafeSqlController : ControllerBase
    {
        private readonly AppDbContext _context;
        private readonly IConfiguration _configuration;
        private readonly ILogger<SafeSqlController> _logger;

        // Safe list for ORDER BY columns
        private readonly HashSet<string> _allowedSortColumns = new(StringComparer.OrdinalIgnoreCase)
        {
            "Id", "Username", "Email", "Role", "CreationTime"
        };

        public SafeSqlController(AppDbContext context, IConfiguration configuration, ILogger<SafeSqlController> logger)
        {
            _context = context;
            _configuration = configuration;
            _logger = logger;
        }

        private string GetConnectionString() => _configuration.GetConnectionString("DefaultConnection")!;

        /// <summary>
        /// SAFE: Parameterized query with validation
        /// Input validation prevents injection attempts
        /// </summary>
        [HttpGet("user")]
        public async Task<IActionResult> GetUser([Required] string username)
        {
            // Input validation
            if (string.IsNullOrWhiteSpace(username))
                return BadRequest("Username is required");

            if (username.Length > 100)
                return BadRequest("Username too long");

            // Additional validation: only allow alphanumeric, dots, underscores, hyphens
            if (!System.Text.RegularExpressions.Regex.IsMatch(username, @"^[a-zA-Z0-9._-]+$"))
                return BadRequest("Username contains invalid characters");

            try
            {
                await using var connection = new NpgsqlConnection(GetConnectionString());
                await connection.OpenAsync();

                // SAFE: Parameterized query - SQL treats parameter as data, not code
                const string sql = "SELECT \"Id\", \"Username\", \"Email\", \"Role\" FROM \"Users\" WHERE \"Username\" = @username";
                
                await using var command = new NpgsqlCommand(sql, connection);
                command.Parameters.AddWithValue("@username", username);

                _logger.LogInformation("SAFE QUERY executed with parameter: {Username}", username);

                await using var reader = await command.ExecuteReaderAsync();

                if (await reader.ReadAsync())
                {
                        var user = new UserDto(
                            reader["Id"].ToString(),
                            reader["Username"].ToString(),
                            reader["Email"].ToString(),
                            reader["Role"].ToString()
                        );

                    return Ok(new { 
                        Message = "User found safely", 
                        User = user 
                    });
                }

                return NotFound(new { Message = "User not found" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Database error in safe endpoint");
                // Don't expose internal error details
                return StatusCode(500, new { Message = "An error occurred while processing your request" });
            }
        }

        /// <summary>
        /// SAFE: Entity Framework Core with LINQ (automatically parameterized)
        /// </summary>
        [HttpGet("user-ef")]
        public async Task<IActionResult> GetUserWithEF([Required] string username)
        {
            // Input validation
            if (string.IsNullOrWhiteSpace(username) || username.Length > 100)
                return BadRequest("Invalid username");

            if (!System.Text.RegularExpressions.Regex.IsMatch(username, @"^[a-zA-Z0-9._-]+$"))
                return BadRequest("Username contains invalid characters");

            try
            {
                // EF Core automatically uses parameterized queries
                var user = await _context.Users
                    .Where(u => u.Username == username)
                    .Select(u => new UserDto(u.Id, u.Username, u.Email, u.Role))
                    .FirstOrDefaultAsync();

                if (user == null)
                    return NotFound(new { Message = "User not found" });

                return Ok(new { 
                    Message = "User found safely with EF Core", 
                    User = user 
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Database error in EF endpoint");
                return StatusCode(500, new { Message = "An error occurred while processing your request" });
            }
        }

        /// <summary>
        /// SAFE: Parameterized LIKE query with input sanitization
        /// </summary>
        [HttpGet("search")]
        public async Task<IActionResult> SearchUsers([Required] string query)
        {
            // Input validation
            if (string.IsNullOrWhiteSpace(query))
                return BadRequest("Search query is required");

            if (query.Length > 50)
                return BadRequest("Search query too long");

            // Sanitize input: remove special characters that could be problematic
            var sanitizedQuery = System.Text.RegularExpressions.Regex.Replace(query, @"[^\w\s.-]", "");
            
            if (string.IsNullOrWhiteSpace(sanitizedQuery))
                return BadRequest("Search query contains only invalid characters");

            try
            {
                await using var connection = new NpgsqlConnection(GetConnectionString());
                await connection.OpenAsync();

                // SAFE: Parameterized LIKE query
                const string sql = """
                    SELECT "Id", "Username", "Email", "Role" 
                    FROM "Users" 
                    WHERE "Username" ILIKE @searchPattern OR "Email" ILIKE @searchPattern
                    LIMIT 20
                    """;
                
                await using var command = new NpgsqlCommand(sql, connection);
                command.Parameters.AddWithValue("@searchPattern", $"%{sanitizedQuery}%");

                _logger.LogInformation("SAFE SEARCH executed with sanitized query: {Query}", sanitizedQuery);

                await using var reader = await command.ExecuteReaderAsync();

                var users = new List<UserDto>();
                while (await reader.ReadAsync())
                {
                        users.Add(new UserDto(
                            reader["Id"].ToString(),
                            reader["Username"].ToString(),
                            reader["Email"].ToString(),
                            reader["Role"].ToString()
                        ));
                }

                return Ok(new { 
                    Message = "Search completed safely", 
                    Users = users,
                    SearchedFor = sanitizedQuery
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Database error in safe search endpoint");
                return StatusCode(500, new { Message = "An error occurred while processing your request" });
            }
        }

        /// <summary>
        /// SAFE: Allowlist validation for dynamic ORDER BY
        /// </summary>
        [HttpGet("users-sorted")]
        public async Task<IActionResult> GetUsersSorted(string sortBy = "Username", string sortDirection = "ASC")
        {
            // Validate sort column against allowlist
            if (!_allowedSortColumns.Contains(sortBy))
            {
                return BadRequest($"Invalid sort column. Allowed values: {string.Join(", ", _allowedSortColumns)}");
            }

            // Validate sort direction
            if (!string.Equals(sortDirection, "ASC", StringComparison.OrdinalIgnoreCase) && 
                !string.Equals(sortDirection, "DESC", StringComparison.OrdinalIgnoreCase))
            {
                return BadRequest("Sort direction must be ASC or DESC");
            }

            try
            {
                await using var connection = new NpgsqlConnection(GetConnectionString());
                await connection.OpenAsync();

                // SAFE: Use allowlist-validated column name (not parameterized as it's structure, not data)
                var sql = $"SELECT \"Id\", \"Username\", \"Email\", \"Role\" FROM \"Users\" ORDER BY \"{sortBy}\" {sortDirection.ToUpper()}";
                
                await using var command = new NpgsqlCommand(sql, connection);

                _logger.LogInformation("SAFE SORT executed: {SortBy} {SortDirection}", sortBy, sortDirection);

                await using var reader = await command.ExecuteReaderAsync();

                var users = new List<UserDto>();
                while (await reader.ReadAsync())
                {
                        users.Add(new UserDto(
                            reader["Id"].ToString(),
                            reader["Username"].ToString(),
                            reader["Email"].ToString(),
                            reader["Role"].ToString()
                        ));
                }

                return Ok(new { 
                    Message = "Users sorted safely", 
                    Users = users,
                    SortedBy = sortBy,
                    Direction = sortDirection.ToUpper()
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Database error in safe sort endpoint");
                return StatusCode(500, new { Message = "An error occurred while processing your request" });
            }
        }

        /// <summary>
        /// SAFE: Using EF Core with dynamic sorting
        /// </summary>
        [HttpGet("users-sorted-ef")]
        public async Task<IActionResult> GetUsersSortedWithEF(string sortBy = "Username", string sortDirection = "ASC")
        {
            // Validate inputs
            if (!_allowedSortColumns.Contains(sortBy))
            {
                return BadRequest($"Invalid sort column. Allowed values: {string.Join(", ", _allowedSortColumns)}");
            }

            var isDescending = string.Equals(sortDirection, "DESC", StringComparison.OrdinalIgnoreCase);

            try
            {
                // EF Core with dynamic sorting
                var query = _context.Users.AsQueryable();

                query = sortBy.ToLower() switch
                {
                    "id" => isDescending ? query.OrderByDescending(u => u.Id) : query.OrderBy(u => u.Id),
                    "username" => isDescending ? query.OrderByDescending(u => u.Username) : query.OrderBy(u => u.Username),
                    "email" => isDescending ? query.OrderByDescending(u => u.Email) : query.OrderBy(u => u.Email),
                    "role" => isDescending ? query.OrderByDescending(u => u.Role) : query.OrderBy(u => u.Role),
                    "creationtime" => isDescending ? query.OrderByDescending(u => u.CreationTime) : query.OrderBy(u => u.CreationTime),
                    _ => query.OrderBy(u => u.Username)
                };

                var users = await query
                    .Select(u => new UserDto(u.Id, u.Username, u.Email, u.Role))
                    .ToListAsync();

                return Ok(new { 
                    Message = "Users sorted safely with EF Core", 
                    Users = users,
                    SortedBy = sortBy,
                    Direction = sortDirection.ToUpper()
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Database error in EF sort endpoint");
                return StatusCode(500, new { Message = "An error occurred while processing your request" });
            }
        }

        /// <summary>
        /// Get security best practices
        /// </summary>
        [HttpGet("security-practices")]
        public IActionResult GetSecurityPractices()
        {
            return Ok(new
            {
                Message = "✅ SQL Injection Prevention Best Practices",
                Practices = new[]
                {
                    new { 
                        Practice = "Use Parameterized Queries", 
                        Description = "Always use parameters (@param) instead of string concatenation",
                        Example = "SELECT * FROM Users WHERE Username = @username"
                    },
                    new { 
                        Practice = "Input Validation", 
                        Description = "Validate length, format, and allowed characters",
                        Example = "Regex.IsMatch(input, @\"^[a-zA-Z0-9._-]+$\")"
                    },
                    new { 
                        Practice = "Use ORMs", 
                        Description = "Entity Framework Core automatically parameterizes queries",
                        Example = "context.Users.Where(u => u.Username == username)"
                    },
                    new { 
                        Practice = "Allowlist Validation", 
                        Description = "For dynamic SQL elements, use allowlists",
                        Example = "allowedColumns.Contains(sortBy)"
                    },
                    new { 
                        Practice = "Least Privilege", 
                        Description = "Database user should have minimal required permissions",
                        Example = "No DROP, ALTER, or admin rights for application user"
                    },
                    new { 
                        Practice = "Error Handling", 
                        Description = "Don't expose database errors to users",
                        Example = "Log detailed errors, return generic error messages"
                    }
                }
            });
        }
    }
}