using Microsoft.AspNetCore.Mvc;
using MongoDB.Driver;
using ApiSecurity.Dtos;
using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;

namespace ApiSecurity.Controllers
{
    /// <summary>
    /// ✅ SAFE NOSQL INJECTION PREVENTION EXAMPLES
    /// 
    /// This controller demonstrates secure NoSQL practices:
    /// - Typed filters and queries
    /// - Input validation and sanitization
    /// - No user-controlled query structure
    /// - Proper error handling
    /// - Rate limiting considerations
    /// </summary>
    [ApiController]
    [Route("api/safe-nosql")]
    public class SafeMongoController : ControllerBase
    {
        private readonly IMongoCollection<MongoUserDto> _usersCollection;
        private readonly ILogger<SafeMongoController> _logger;

        // Allowed sort fields
        private readonly HashSet<string> _allowedSortFields = new(StringComparer.OrdinalIgnoreCase)
        {
            "Username", "Email", "Role"
        };

        // Allowed roles for filtering
        private readonly HashSet<string> _allowedRoles = new(StringComparer.OrdinalIgnoreCase)
        {
            "Admin", "User", "Guest", "Moderator"
        };

        public SafeMongoController(ILogger<SafeMongoController> logger)
        {
            _logger = logger;
            
            // MongoDB connection setup
            var client = new MongoClient("mongodb://localhost:27017");
            var database = client.GetDatabase("ApiSecurityDemo");
            _usersCollection = database.GetCollection<MongoUserDto>("users_safe");
            
            // Seed some test data if collection is empty
            Task.Run(async () => await SeedTestDataAsync());
        }

        private async Task SeedTestDataAsync()
        {
            try
            {
                var count = await _usersCollection.CountDocumentsAsync(FilterDefinition<MongoUserDto>.Empty);
                if (count == 0)
                {
                    var testUsers = new[]
                    {
                        new MongoUserDto("admin", "admin@test.com", "Admin"),
                        new MongoUserDto("user1", "user1@test.com", "User"),
                        new MongoUserDto("user2", "user2@test.com", "User"),
                        new MongoUserDto("moderator", "moderator@test.com", "Moderator"),
                        new MongoUserDto("guest", "guest@test.com", "Guest")
                    };
                    
                    await _usersCollection.InsertManyAsync(testUsers);
                    _logger.LogInformation("Seeded {Count} test users to safe MongoDB collection", testUsers.Length);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Could not seed MongoDB test data - MongoDB might not be running");
            }
        }

        /// <summary>
        /// SAFE: Typed filter using strongly-typed builder
        /// No user input directly becomes query structure
        /// </summary>
        [HttpGet("user/{username}")]
        public async Task<IActionResult> GetUser([Required] string username)
        {
            // Input validation
            if (string.IsNullOrWhiteSpace(username))
                return BadRequest("Username is required");

            if (username.Length > 50)
                return BadRequest("Username too long");

            // Sanitize input: only allow alphanumeric, dots, underscores, hyphens
            if (!Regex.IsMatch(username, @"^[a-zA-Z0-9._-]+$"))
                return BadRequest("Username contains invalid characters");

            try
            {
                // SAFE: Strongly-typed filter builder - no injection possible
                var filter = Builders<MongoUserDto>.Filter.Eq(u => u.Username, username);
                
                _logger.LogInformation("SAFE MONGO QUERY: Finding user with username: {Username}", username);

                var user = await _usersCollection
                    .Find(filter)
                    .FirstOrDefaultAsync();

                if (user == null)
                    return NotFound(new { Message = "User not found" });

                return Ok(new
                {
                    Message = "User found safely",
                    User = user
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in safe MongoDB user lookup");
                // Don't expose internal error details
                return StatusCode(500, new { Message = "An error occurred while processing your request" });
            }
        }

        /// <summary>
        /// SAFE: Typed search with input validation
        /// Uses FilterDefinitionBuilder for complex queries
        /// </summary>
        [HttpPost("search")]
        public async Task<IActionResult> SearchUsers([FromBody] UserSearchRequest request)
        {
            // Input validation
            if (string.IsNullOrWhiteSpace(request.Username))
                return BadRequest("Username search term is required");

            if (request.Username.Length > 30)
                return BadRequest("Search term too long");

            // Sanitize input: remove special characters
            var sanitizedUsername = Regex.Replace(request.Username, @"[^\w.-]", "");
            
            if (string.IsNullOrWhiteSpace(sanitizedUsername))
                return BadRequest("Search term contains only invalid characters");

            try
            {
                // SAFE: Build typed filter - user input is treated as data only
                var filter = Builders<MongoUserDto>.Filter.Regex(u => u.Username, 
                    new MongoDB.Bson.BsonRegularExpression(Regex.Escape(sanitizedUsername), "i"));
                
                _logger.LogInformation("SAFE MONGO SEARCH: Searching for users with pattern: {Pattern}", sanitizedUsername);

                var users = await _usersCollection
                    .Find(filter)
                    .Limit(20)
                    .ToListAsync();

                return Ok(new
                {
                    Message = "Search completed safely",
                    SearchTerm = sanitizedUsername,
                    Users = users
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in safe MongoDB search");
                return StatusCode(500, new { Message = "An error occurred while processing your request" });
            }
        }

        /// <summary>
        /// SAFE: Role-based filtering with allowlist validation
        /// </summary>
        [HttpGet("users-by-role/{role}")]
        public async Task<IActionResult> GetUsersByRole([Required] string role)
        {
            // Validate role against allowlist
            if (!_allowedRoles.Contains(role))
            {
                return BadRequest($"Invalid role. Allowed values: {string.Join(", ", _allowedRoles)}");
            }

            try
            {
                // SAFE: Allowlist-validated role used in typed filter
                var filter = Builders<MongoUserDto>.Filter.Eq(u => u.Role, role);
                
                _logger.LogInformation("SAFE MONGO ROLE QUERY: Finding users with role: {Role}", role);

                var users = await _usersCollection
                    .Find(filter)
                    .ToListAsync();

                return Ok(new
                {
                    Message = "Users filtered safely by role",
                    Role = role,
                    Users = users
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in safe MongoDB role filter");
                return StatusCode(500, new { Message = "An error occurred while processing your request" });
            }
        }

        /// <summary>
        /// SAFE: Complex filtering with multiple typed conditions
        /// </summary>
        [HttpGet("users")]
        public async Task<IActionResult> GetUsers(
            string? role = null, 
            string? emailDomain = null, 
            string sortBy = "Username", 
            string sortDirection = "ASC",
            int page = 1,
            int pageSize = 10)
        {
            // Validate pagination
            if (page < 1) page = 1;
            if (pageSize < 1 || pageSize > 50) pageSize = 10;

            // Validate sort parameters
            if (!_allowedSortFields.Contains(sortBy))
            {
                return BadRequest($"Invalid sort field. Allowed values: {string.Join(", ", _allowedSortFields)}");
            }

            var isDescending = string.Equals(sortDirection, "DESC", StringComparison.OrdinalIgnoreCase);

            try
            {
                // SAFE: Build complex filter using typed builders
                var filterBuilder = Builders<MongoUserDto>.Filter;
                var filters = new List<FilterDefinition<MongoUserDto>>();

                // Role filter (if provided and valid)
                if (!string.IsNullOrWhiteSpace(role))
                {
                    if (!_allowedRoles.Contains(role))
                        return BadRequest($"Invalid role. Allowed values: {string.Join(", ", _allowedRoles)}");
                    
                    filters.Add(filterBuilder.Eq(u => u.Role, role));
                }

                // Email domain filter (if provided)
                if (!string.IsNullOrWhiteSpace(emailDomain))
                {
                    // Sanitize email domain
                    var sanitizedDomain = Regex.Replace(emailDomain, @"[^\w.-]", "");
                    if (!string.IsNullOrWhiteSpace(sanitizedDomain) && sanitizedDomain.Length <= 50)
                    {
                        filters.Add(filterBuilder.Regex(u => u.Email, 
                            new MongoDB.Bson.BsonRegularExpression($"@{Regex.Escape(sanitizedDomain)}", "i")));
                    }
                }

                // Combine filters
                var finalFilter = filters.Count > 0 
                    ? filterBuilder.And(filters) 
                    : FilterDefinition<MongoUserDto>.Empty;

                // SAFE: Typed sorting
                var sortDefinition = sortBy.ToLower() switch
                {
                    "username" => isDescending 
                        ? Builders<MongoUserDto>.Sort.Descending(u => u.Username)
                        : Builders<MongoUserDto>.Sort.Ascending(u => u.Username),
                    "email" => isDescending 
                        ? Builders<MongoUserDto>.Sort.Descending(u => u.Email)
                        : Builders<MongoUserDto>.Sort.Ascending(u => u.Email),
                    "role" => isDescending 
                        ? Builders<MongoUserDto>.Sort.Descending(u => u.Role)
                        : Builders<MongoUserDto>.Sort.Ascending(u => u.Role),
                    _ => Builders<MongoUserDto>.Sort.Ascending(u => u.Username)
                };

                _logger.LogInformation("SAFE MONGO COMPLEX QUERY: Role={Role}, Domain={Domain}, Sort={Sort} {Direction}", 
                    role, emailDomain, sortBy, sortDirection);

                var users = await _usersCollection
                    .Find(finalFilter)
                    .Sort(sortDefinition)
                    .Skip((page - 1) * pageSize)
                    .Limit(pageSize)
                    .ToListAsync();

                var totalCount = await _usersCollection.CountDocumentsAsync(finalFilter);

                return Ok(new
                {
                    Message = "Users retrieved safely with complex filtering",
                    Filters = new { Role = role, EmailDomain = emailDomain },
                    Sorting = new { Field = sortBy, Direction = sortDirection },
                    Pagination = new { Page = page, PageSize = pageSize, TotalCount = totalCount },
                    Users = users
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in safe MongoDB complex query");
                return StatusCode(500, new { Message = "An error occurred while processing your request" });
            }
        }

        /// <summary>
        /// SAFE: Aggregation pipeline with typed stages
        /// </summary>
        [HttpGet("statistics")]
        public async Task<IActionResult> GetUserStatistics()
        {
            try
            {
                // SAFE: Typed aggregation pipeline
                var pipeline = new[]
                {
                    new MongoDB.Bson.BsonDocument("$group", new MongoDB.Bson.BsonDocument
                    {
                        ["_id"] = "$Role",
                        ["count"] = new MongoDB.Bson.BsonDocument("$sum", 1)
                    }),
                    new MongoDB.Bson.BsonDocument("$sort", new MongoDB.Bson.BsonDocument("count", -1))
                };

                _logger.LogInformation("SAFE MONGO AGGREGATION: Getting user statistics by role");

                var results = await _usersCollection
                    .Aggregate<MongoDB.Bson.BsonDocument>(pipeline)
                    .ToListAsync();

                var statistics = results.Select(doc => new
                {
                    Role = doc.GetValue("_id").AsString,
                    Count = doc.GetValue("count").AsInt32
                }).ToList();

                return Ok(new
                {
                    Message = "Statistics generated safely",
                    RoleStatistics = statistics,
                    TotalUsers = statistics.Sum(s => s.Count)
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in safe MongoDB aggregation");
                return StatusCode(500, new { Message = "An error occurred while processing your request" });
            }
        }

        /// <summary>
        /// Get NoSQL security best practices
        /// </summary>
        [HttpGet("security-practices")]
        public IActionResult GetSecurityPractices()
        {
            return Ok(new
            {
                Message = "✅ NoSQL Injection Prevention Best Practices",
                Practices = new[]
                {
                    new
                    {
                        Practice = "Use Typed Filters",
                        Description = "Always use FilterDefinitionBuilder instead of parsing user JSON",
                        Example = "Builders<User>.Filter.Eq(u => u.Username, username)"
                    },
                    new
                    {
                        Practice = "Input Validation",
                        Description = "Validate and sanitize all user inputs",
                        Example = "Regex.IsMatch(input, @\"^[a-zA-Z0-9._-]+$\")"
                    },
                    new
                    {
                        Practice = "Never Parse User JSON",
                        Description = "Don't use BsonDocument.Parse(userInput) as filters",
                        Example = "Avoid: Find(BsonDocument.Parse(userFilter))"
                    },
                    new
                    {
                        Practice = "Disable JavaScript Operators",
                        Description = "Disable $where and other JavaScript execution operators",
                        Example = "MongoDB config: security.javascriptEnabled: false"
                    },
                    new
                    {
                        Practice = "Use Allowlists",
                        Description = "Validate dynamic elements against allowlists",
                        Example = "allowedSortFields.Contains(sortBy)"
                    },
                    new
                    {
                        Practice = "Escape Regex Input",
                        Description = "Always escape user input in regex patterns",
                        Example = "Regex.Escape(userPattern)"
                    },
                    new
                    {
                        Practice = "Limit Query Results",
                        Description = "Always apply reasonable limits to queries",
                        Example = ".Limit(maxResults)"
                    },
                    new
                    {
                        Practice = "Proper Error Handling",
                        Description = "Don't expose database errors to users",
                        Example = "Log detailed errors, return generic messages"
                    }
                }
            });
        }

        /// <summary>
        /// Check MongoDB connection status for safe collection
        /// </summary>
        [HttpGet("status")]
        public async Task<IActionResult> GetStatus()
        {
            try
            {
                var count = await _usersCollection.CountDocumentsAsync(FilterDefinition<MongoUserDto>.Empty);
                return Ok(new
                {
                    Message = "Safe MongoDB connection successful",
                    UserCount = count,
                    DatabaseName = "ApiSecurityDemo",
                    CollectionName = "users_safe",
                    SecurityFeatures = new[]
                    {
                        "Typed filters only",
                        "Input validation",
                        "No user-controlled query structure",
                        "Allowlist validation",
                        "Regex escaping"
                    }
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in safe MongoDB aggregation");
                return StatusCode(500, new { Message = "An error occurred while processing your request" });
            }
        }
    }
}