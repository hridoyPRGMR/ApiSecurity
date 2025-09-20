# SQL and NoSQL Injection Examples and Prevention

⚠️ **EDUCATIONAL PURPOSE ONLY** - These examples are for defensive, educational, and testing use only. Don't use them against systems you don't own or have permission to test.

## Overview

This project demonstrates both vulnerable and secure implementations for SQL and NoSQL database operations. Each section contains:

- **Vulnerable examples** (what NOT to do)
- **Safe replacements** (secure implementations)
- **Attack payloads** (for defensive testing)
- **Prevention checklists**

## 🚨 SQL Injection Examples

### Vulnerable SQL Controller (`/api/vulnerable-sql`)

The `VulnerableSqlController` demonstrates dangerous practices:

#### 1. String Concatenation in WHERE Clause

```csharp
// DANGEROUS - NEVER DO THIS!
var sql = $"SELECT \"Id\", \"Username\", \"Email\", \"Role\" FROM \"Users\" WHERE \"Username\" = '{username}'";
```

**Attack Payloads:**
- `admin' OR '1'='1' --` - Returns all users
- `'; DROP TABLE Users; --` - Attempts to delete table
- `' UNION SELECT version(), current_user, current_database() --` - Information disclosure

**Test Endpoints:**
- `GET /api/vulnerable-sql/user?username=admin' OR '1'='1' --`
- `GET /api/vulnerable-sql/search?query=' UNION SELECT "Id", "Username", "Email", "Role" FROM "Users" --`

#### 2. Dynamic LIKE Queries

```csharp
// DANGEROUS - String concatenation in LIKE
var sql = $"SELECT * FROM \"Users\" WHERE \"Username\" LIKE '%{query}%' OR \"Email\" LIKE '%{query}%'";
```

#### 3. Dynamic ORDER BY

```csharp
// DANGEROUS - User-controlled ORDER BY
var sql = $"SELECT * FROM \"Users\" ORDER BY \"{sortBy}\"";
```

**Attack Payload:**
- `sortBy=1; DROP TABLE Users; --`

### Safe SQL Controller (`/api/safe-sql`)

The `SafeSqlController` demonstrates secure practices:

#### 1. Parameterized Queries

```csharp
// SAFE - Parameters treated as data, not code
const string sql = "SELECT \"Id\", \"Username\", \"Email\", \"Role\" FROM \"Users\" WHERE \"Username\" = @username";
command.Parameters.AddWithValue("@username", username);
```

#### 2. Input Validation

```csharp
// Validate length
if (username.Length > 100)
    return BadRequest("Username too long");

// Validate format
if (!Regex.IsMatch(username, @"^[a-zA-Z0-9._-]+$"))
    return BadRequest("Username contains invalid characters");
```

#### 3. Allowlist Validation for Dynamic Elements

```csharp
private readonly HashSet<string> _allowedSortColumns = new(StringComparer.OrdinalIgnoreCase)
{
    "Id", "Username", "Email", "Role", "CreationTime"
};

if (!_allowedSortColumns.Contains(sortBy))
    return BadRequest($"Invalid sort column. Allowed values: {string.Join(", ", _allowedSortColumns)}");
```

#### 4. Entity Framework Core (Automatically Parameterized)

```csharp
// EF Core automatically uses parameterized queries
var user = await _context.Users
    .Where(u => u.Username == username)
    .FirstOrDefaultAsync();
```

## 🚨 NoSQL Injection Examples

### Vulnerable MongoDB Controller (`/api/vulnerable-nosql`)

The `VulnerableMongoController` demonstrates NoSQL injection risks:

#### 1. Raw JSON Filter Parsing

```csharp
// DANGEROUS - User controls query structure
var filterDocument = BsonDocument.Parse(request.Filter);
var results = await _usersCollection.Find(filterDocument).ToListAsync();
```

**Attack Payloads:**
- `{ "filter": "{ \"username\": { \"$ne\": null } }" }` - Returns all users
- `{ "filter": "{ \"$where\": \"function() { return true; }\" }" }` - JavaScript injection
- `{ "filter": "{ \"role\": { \"$regex\": \".*\" } }" }` - Matches all roles

#### 2. JavaScript Injection via $where

```csharp
// EXTREMELY DANGEROUS - Allows arbitrary JavaScript execution
var filterDocument = BsonDocument.Parse(request.Filter);
```

**Attack Payload:**
- `{ "filter": "{ \"$where\": \"function() { return this.role === 'Admin' || true; }\" }" }`

#### 3. Operator Injection

```csharp
// DANGEROUS - Direct JSON to BsonDocument conversion
var filterDocument = BsonDocument.Parse(json);
```

**Attack Payload:**
- `{ "username": { "$ne": null }, "role": { "$in": ["Admin", "User"] } }`

#### 4. Regex Injection

```csharp
// DANGEROUS - User-controlled regex
var regexFilter = new BsonDocument
{
    ["username"] = new BsonDocument { ["$regex"] = pattern, ["$options"] = options }
};
```

**Attack Payloads:**
- `pattern=.*&options=i` - Matches all usernames
- `pattern=^(a+)+$` - ReDoS (Regular Expression Denial of Service)

### Safe MongoDB Controller (`/api/safe-nosql`)

The `SafeMongoController` demonstrates secure NoSQL practices:

#### 1. Typed Filters

```csharp
// SAFE - Strongly-typed filter builder
var filter = Builders<MongoUserDto>.Filter.Eq(u => u.Username, username);
var user = await _usersCollection.Find(filter).FirstOrDefaultAsync();
```

#### 2. Input Validation and Sanitization

```csharp
// Validate format
if (!Regex.IsMatch(username, @"^[a-zA-Z0-9._-]+$"))
    return BadRequest("Username contains invalid characters");

// Sanitize for search
var sanitizedUsername = Regex.Replace(request.Username, @"[^\w.-]", "");
```

#### 3. Escaped Regex Patterns

```csharp
// SAFE - Escape user input in regex
var filter = Builders<MongoUserDto>.Filter.Regex(u => u.Username, 
    new BsonRegularExpression(Regex.Escape(sanitizedUsername), "i"));
```

#### 4. Allowlist Validation

```csharp
private readonly HashSet<string> _allowedRoles = new(StringComparer.OrdinalIgnoreCase)
{
    "Admin", "User", "Guest", "Moderator"
};

if (!_allowedRoles.Contains(role))
    return BadRequest($"Invalid role. Allowed values: {string.Join(", ", _allowedRoles)}");
```

## 🛡️ SQL Injection Prevention Checklist

### ✅ Primary Defenses

- [ ] **Use Parameterized Queries** - Always use `@parameters` instead of string concatenation
- [ ] **Use Stored Procedures** - With parameterized inputs
- [ ] **Use ORMs** - Entity Framework Core, Dapper with parameters
- [ ] **Escape User Input** - If parameterization is impossible (rare cases)

### ✅ Additional Defenses

- [ ] **Input Validation** - Length, format, character allowlists
- [ ] **Allowlist Validation** - For dynamic SQL elements (table names, column names)
- [ ] **Least Privilege** - Database user with minimal required permissions
- [ ] **Error Handling** - Don't expose database errors to users
- [ ] **Regular Updates** - Keep database and frameworks updated

### ✅ Code Review Checklist

- [ ] No string concatenation in SQL queries (`$"SELECT * FROM Users WHERE id = '{id}'"`)
- [ ] All user inputs are parameterized (`@param`, `?`, etc.)
- [ ] Dynamic SQL elements use allowlist validation
- [ ] Database connection uses least-privilege user
- [ ] Error messages don't reveal database structure

## 🛡️ NoSQL Injection Prevention Checklist

### ✅ Primary Defenses

- [ ] **Use Typed Filters** - FilterDefinitionBuilder instead of raw JSON
- [ ] **Never Parse User JSON** - Don't use `BsonDocument.Parse(userInput)`
- [ ] **Disable JavaScript** - Turn off `$where` and server-side JavaScript
- [ ] **Validate Input Structure** - Use DTOs and strong typing

### ✅ Additional Defenses

- [ ] **Input Validation** - Sanitize and validate all inputs
- [ ] **Escape Regex Patterns** - Use `Regex.Escape()` for user input in regex
- [ ] **Limit Query Results** - Always apply reasonable limits
- [ ] **Allowlist Validation** - For dynamic elements (sort fields, etc.)
- [ ] **Rate Limiting** - Prevent automated injection attempts

### ✅ MongoDB-Specific Settings

- [ ] **Disable JavaScript Execution** - `security.javascriptEnabled: false`
- [ ] **Enable Authentication** - Require authentication for database access
- [ ] **Use Role-Based Access** - Limit user permissions
- [ ] **Network Security** - Bind to specific interfaces, use TLS

### ✅ Code Review Checklist

- [ ] No `BsonDocument.Parse()` with user input
- [ ] No direct JSON-to-filter conversion
- [ ] All regex patterns escape user input
- [ ] Query limits are applied
- [ ] JavaScript operators (`$where`, `$function`) are not used

## 🧪 Testing Your Defenses

### SQL Injection Test Cases

1. **Authentication Bypass**
   - `admin' OR '1'='1' --`
   - `admin' OR 'a'='a`
   - `' OR 1=1 #`

2. **Union-Based Attacks**
   - `' UNION SELECT username, password FROM admin_users --`
   - `' UNION SELECT version(), database(), user() --`

3. **Blind SQL Injection**
   - `' AND (SELECT SUBSTRING(username,1,1) FROM users WHERE username='admin')='a' --`
   - `' AND (SELECT COUNT(*) FROM information_schema.tables)>0 --`

4. **Time-Based Attacks**
   - `'; WAITFOR DELAY '00:00:05' --` (SQL Server)
   - `'; SELECT pg_sleep(5) --` (PostgreSQL)

### NoSQL Injection Test Cases

1. **Always-True Conditions**
   - `{"username": {"$ne": null}}`
   - `{"$where": "function() { return true; }"}`

2. **JavaScript Injection**
   - `{"$where": "function() { return this.username === 'admin' || true; }"}`

3. **Operator Injection**
   - `{"username": {"$regex": ".*"}, "role": {"$in": ["Admin", "User"]}}`

4. **ReDoS Attacks**
   - `{"username": {"$regex": "^(a+)+$"}}`

## 🔧 Setup Instructions

### Prerequisites

- .NET 9.0 SDK
- PostgreSQL database
- MongoDB (optional, for NoSQL examples)

### Database Setup

1. **PostgreSQL Setup:**
   ```bash
   # Create database
   createdb ApiSecurityDemo
   
   # Run migrations
   dotnet ef database update
   ```

2. **MongoDB Setup (Optional):**
   ```bash
   # Install and start MongoDB
   mongod --dbpath /path/to/data
   ```

### Configuration

Update `appsettings.json` with your database connection strings:

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Host=localhost;Database=ApiSecurityDemo;Username=your_user;Password=your_password"
  }
}
```

### Running the Application

```bash
dotnet run
```

Navigate to `https://localhost:5001` to see the Swagger UI with all endpoints.

## 📚 Additional Resources

- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP NoSQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)
- [Entity Framework Core Security](https://docs.microsoft.com/en-us/ef/core/miscellaneous/security)
- [MongoDB Security Checklist](https://docs.mongodb.com/manual/administration/security-checklist/)

## ⚠️ Legal Disclaimer

These examples are provided for educational and defensive testing purposes only. Only use these techniques on systems you own or have explicit permission to test. Unauthorized testing of web applications is illegal and unethical.

Always ensure you have proper authorization before conducting any security testing.