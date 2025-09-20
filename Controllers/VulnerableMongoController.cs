using Microsoft.AspNetCore.Mvc;
using MongoDB.Bson;
using MongoDB.Driver;
using ApiSecurity.Dtos;
using System.Text.Json;

namespace ApiSecurity.Controllers
{
    /// <summary>
    /// ⚠️ VULNERABLE NOSQL INJECTION EXAMPLES - FOR EDUCATIONAL PURPOSES ONLY
    /// 
    /// This controller demonstrates NoSQL injection vulnerabilities in MongoDB.
    /// DO NOT use these patterns in production code!
    /// 
    /// Attack Examples:
    /// 1. POST /api/vulnerable-nosql/find with { "filter": "{ \"username\": { \"$ne\": null } }" }
    /// 2. POST /api/vulnerable-nosql/find with { "filter": "{ \"$where\": \"function() { return true; }\" }" }
    /// 3. POST /api/vulnerable-nosql/find with { "filter": "{ \"role\": { \"$regex\": \".*\" } }" }
    /// </summary>
    [ApiController]
    [Route("api/vulnerable-nosql")]
    public class VulnerableMongoController : ControllerBase
    {
        private readonly IMongoCollection<BsonDocument> _usersCollection;
        private readonly ILogger<VulnerableMongoController> _logger;

        public VulnerableMongoController(ILogger<VulnerableMongoController> logger)
        {
            _logger = logger;
            
            // MongoDB connection setup
            var client = new MongoClient("mongodb://localhost:27017");
            var database = client.GetDatabase("ApiSecurityDemo");
            _usersCollection = database.GetCollection<BsonDocument>("users");
            
            // Seed some test data if collection is empty
            Task.Run(async () => await SeedTestDataAsync());
        }

        private async Task SeedTestDataAsync()
        {
            try
            {
                var count = await _usersCollection.CountDocumentsAsync(new BsonDocument());
                if (count == 0)
                {
                    var testUsers = new[]
                    {
                        new BsonDocument { ["username"] = "admin", ["email"] = "admin@test.com", ["role"] = "Admin", ["password"] = "secret123" },
                        new BsonDocument { ["username"] = "user1", ["email"] = "user1@test.com", ["role"] = "User", ["password"] = "password1" },
                        new BsonDocument { ["username"] = "user2", ["email"] = "user2@test.com", ["role"] = "User", ["password"] = "password2" },
                        new BsonDocument { ["username"] = "guest", ["email"] = "guest@test.com", ["role"] = "Guest", ["password"] = "guest123" }
                    };
                    
                    await _usersCollection.InsertManyAsync(testUsers);
                    _logger.LogInformation("Seeded {Count} test users to MongoDB", testUsers.Length);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Could not seed MongoDB test data - MongoDB might not be running");
            }
        }

        /// <summary>
        /// VULNERABLE: Accepts raw JSON filter that becomes MongoDB query
        /// Attack: { "filter": "{ \"username\": { \"$ne\": null } }" }
        /// </summary>
        [HttpPost("find")]
        public async Task<IActionResult> FindUsers([FromBody] MongoSearchRequest request)
        {
            if (string.IsNullOrWhiteSpace(request.Filter))
                return BadRequest("Filter is required");

            try
            {
                // DANGEROUS: Parsing user input as MongoDB filter - NEVER DO THIS!
                var filterDocument = BsonDocument.Parse(request.Filter);
                
                _logger.LogWarning("VULNERABLE MONGO QUERY: {Filter}", request.Filter);

                var results = await _usersCollection
                    .Find(filterDocument)
                    .Limit(20)
                    .ToListAsync();

                return Ok(new
                {
                    Message = "Query executed (this could return unauthorized data!)",
                    Filter = request.Filter,
                    Results = results.Select(doc => new
                    {
                        Id = doc.GetValue("_id", "").ToString(),
                        Username = doc.GetValue("username", "").AsString,
                        Email = doc.GetValue("email", "").AsString,
                        Role = doc.GetValue("role", "").AsString,
                        // Note: Password would be exposed in real attack!
                        Password = doc.GetValue("password", "").AsString
                    }),
                    Warning = "⚠️ In a real attack, sensitive data like passwords would be exposed!"
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in vulnerable MongoDB endpoint");
                return StatusCode(500, new
                {
                    Message = "Query execution failed",
                    Error = ex.Message,
                    Hint = "Error details could reveal database structure to attackers!"
                });
            }
        }

        /// <summary>
        /// VULNERABLE: JavaScript injection via $where operator
        /// Attack: { "filter": "{ \"$where\": \"function() { return this.role === 'Admin' || true; }\" }" }
        /// </summary>
        [HttpPost("find-where")]
        public async Task<IActionResult> FindUsersWithWhere([FromBody] MongoSearchRequest request)
        {
            if (string.IsNullOrWhiteSpace(request.Filter))
                return BadRequest("Filter is required");

            try
            {
                // DANGEROUS: Allows JavaScript execution via $where - EXTREMELY DANGEROUS!
                var filterDocument = BsonDocument.Parse(request.Filter);
                
                _logger.LogWarning("VULNERABLE MONGO $WHERE QUERY: {Filter}", request.Filter);

                // This is dangerous because $where allows arbitrary JavaScript execution
                var results = await _usersCollection
                    .Find(filterDocument)
                    .Limit(20)
                    .ToListAsync();

                return Ok(new
                {
                    Message = "JavaScript query executed (DANGEROUS!)",
                    Filter = request.Filter,
                    Results = results.Select(doc => new
                    {
                        Id = doc.GetValue("_id", "").ToString(),
                        Username = doc.GetValue("username", "").AsString,
                        Email = doc.GetValue("email", "").AsString,
                        Role = doc.GetValue("role", "").AsString
                    }),
                    Warning = "⚠️ $where operator allows arbitrary JavaScript execution!"
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in vulnerable $where endpoint");
                return StatusCode(500, new
                {
                    Message = "JavaScript query execution failed",
                    Error = ex.Message
                });
            }
        }

        /// <summary>
        /// VULNERABLE: Operator injection via direct object construction
        /// Attack: { "username": { "$ne": null }, "role": { "$in": ["Admin", "User"] } }
        /// </summary>
        [HttpPost("find-object")]
        public async Task<IActionResult> FindUsersWithObject([FromBody] JsonElement requestBody)
        {
            try
            {
                // DANGEROUS: Converting JSON directly to BsonDocument allows operator injection
                var json = requestBody.GetRawText();
                var filterDocument = BsonDocument.Parse(json);
                
                _logger.LogWarning("VULNERABLE MONGO OBJECT QUERY: {Json}", json);

                var results = await _usersCollection
                    .Find(filterDocument)
                    .Limit(20)
                    .ToListAsync();

                return Ok(new
                {
                    Message = "Object query executed (could bypass intended logic!)",
                    Query = json,
                    Results = results.Select(doc => new
                    {
                        Id = doc.GetValue("_id", "").ToString(),
                        Username = doc.GetValue("username", "").AsString,
                        Email = doc.GetValue("email", "").AsString,
                        Role = doc.GetValue("role", "").AsString
                    }),
                    Warning = "⚠️ Direct object parsing allows MongoDB operator injection!"
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in vulnerable object endpoint");
                return StatusCode(500, new
                {
                    Message = "Object query execution failed",
                    Error = ex.Message
                });
            }
        }

        /// <summary>
        /// VULNERABLE: Regex injection
        /// Attack: { "username": ".*", "options": "i" } - matches all usernames
        /// </summary>
        [HttpGet("search-regex")]
        public async Task<IActionResult> SearchUsersWithRegex(string pattern, string options = "")
        {
            if (string.IsNullOrWhiteSpace(pattern))
                return BadRequest("Pattern is required");

            try
            {
                // DANGEROUS: User-controlled regex pattern - can cause ReDoS or bypass filters
                var regexFilter = new BsonDocument
                {
                    ["username"] = new BsonDocument
                    {
                        ["$regex"] = pattern,
                        ["$options"] = options
                    }
                };

                _logger.LogWarning("VULNERABLE REGEX QUERY: Pattern={Pattern}, Options={Options}", pattern, options);

                var results = await _usersCollection
                    .Find(regexFilter)
                    .Limit(20)
                    .ToListAsync();

                return Ok(new
                {
                    Message = "Regex search executed (could match unintended data!)",
                    Pattern = pattern,
                    Options = options,
                    Results = results.Select(doc => new
                    {
                        Id = doc.GetValue("_id", "").ToString(),
                        Username = doc.GetValue("username", "").AsString,
                        Email = doc.GetValue("email", "").AsString,
                        Role = doc.GetValue("role", "").AsString
                    }),
                    Warning = "⚠️ User-controlled regex can bypass security filters!"
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in vulnerable regex endpoint");
                return StatusCode(500, new
                {
                    Message = "Regex query execution failed",
                    Error = ex.Message
                });
            }
        }

        /// <summary>
        /// Get NoSQL attack examples for testing
        /// </summary>
        [HttpGet("attack-examples")]
        public IActionResult GetNoSqlAttackExamples()
        {
            return Ok(new
            {
                Message = "⚠️ NoSQL Injection Attack Examples - Use only for defensive testing!",
                Examples = new[]
                {
                    new
                    {
                        Attack = "Always-true condition",
                        Payload = "{ \"filter\": \"{ \\\"username\\\": { \\\"$ne\\\": null } }\" }",
                        Endpoint = "POST /api/vulnerable-nosql/find",
                        Impact = "Returns all users regardless of intended filter"
                    },
                    new
                    {
                        Attack = "JavaScript injection",
                        Payload = "{ \"filter\": \"{ \\\"$where\\\": \\\"function() { return true; }\\\" }\" }",
                        Endpoint = "POST /api/vulnerable-nosql/find-where",
                        Impact = "Executes arbitrary JavaScript, returns all documents"
                    },
                    new
                    {
                        Attack = "Operator injection",
                        Payload = "{ \"username\": { \"$ne\": null }, \"role\": { \"$in\": [\"Admin\", \"User\"] } }",
                        Endpoint = "POST /api/vulnerable-nosql/find-object",
                        Impact = "Uses MongoDB operators to bypass intended logic"
                    },
                    new
                    {
                        Attack = "Regex bypass",
                        Payload = "pattern=.*&options=i",
                        Endpoint = "GET /api/vulnerable-nosql/search-regex?pattern=.*&options=i",
                        Impact = "Matches all usernames using regex wildcard"
                    },
                    new
                    {
                        Attack = "ReDoS (Regex DoS)",
                        Payload = "pattern=^(a+)+$&options=",
                        Endpoint = "GET /api/vulnerable-nosql/search-regex?pattern=^(a+)+$",
                        Impact = "Catastrophic backtracking can cause service denial"
                    }
                },
                TestingTips = new[]
                {
                    "Ensure MongoDB is running on localhost:27017",
                    "Use tools like Postman or curl for POST requests",
                    "Check server logs to see the vulnerable queries being executed",
                    "Try combining multiple operators for more complex attacks"
                }
            });
        }

        /// <summary>
        /// Check MongoDB connection status
        /// </summary>
        [HttpGet("status")]
        public async Task<IActionResult> GetStatus()
        {
            try
            {
                var count = await _usersCollection.CountDocumentsAsync(new BsonDocument());
                return Ok(new
                {
                    Message = "MongoDB connection successful",
                    UserCount = count,
                    DatabaseName = "ApiSecurityDemo",
                    CollectionName = "users"
                });
            }
            catch (Exception ex)
            {
                return StatusCode(500, new
                {
                    Message = "MongoDB connection failed",
                    Error = ex.Message,
                    Suggestion = "Make sure MongoDB is running on localhost:27017"
                });
            }
        }
    }
}