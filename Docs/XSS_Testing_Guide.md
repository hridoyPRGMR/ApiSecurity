# XSS Protection Testing Script

This script demonstrates how to test the XSS protection endpoints.

## Test the Application

The application is now running with improved XSS protection. Here are the available endpoints:

### XSS Demo Endpoints

1. **GET /api/xssdemo/health** - Check the health and configuration of XSS protection
2. **POST /api/xssdemo/vulnerable** - ⚠️ Intentionally vulnerable endpoint (for testing)
3. **POST /api/xssdemo/safe-strict** - ✅ Safe endpoint with strict sanitization 
4. **POST /api/xssdemo/safe-rich-text** - ✅ Safe endpoint allowing some formatting
5. **GET /api/xssdemo** - Get all comments
6. **GET /api/xssdemo/test-payloads** - Test common XSS payloads against sanitizers

### Testing with PowerShell/Command Line

```powershell
# Test health endpoint
Invoke-RestMethod -Uri "http://localhost:5265/api/xssdemo/health" -Method GET

# Test vulnerable endpoint (DO NOT USE IN PRODUCTION)
$vulnerablePayload = @{
    authorId = "test-user"
    text = "<script>alert('XSS Attack!')</script>"
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://localhost:5265/api/xssdemo/vulnerable" -Method POST -Body $vulnerablePayload -ContentType "application/json"

# Test safe strict endpoint
$safePayload = @{
    authorId = "test-user"
    text = "<script>alert('XSS Attack!')</script><p>This is <strong>safe</strong> content</p>"
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://localhost:5265/api/xssdemo/safe-strict" -Method POST -Body $safePayload -ContentType "application/json"

# Test safe rich-text endpoint
Invoke-RestMethod -Uri "http://localhost:5265/api/xssdemo/safe-rich-text" -Method POST -Body $safePayload -ContentType "application/json"

# Test payload sanitization
Invoke-RestMethod -Uri "http://localhost:5265/api/xssdemo/test-payloads" -Method GET
```

### Testing with curl

```bash
# Test health
curl -X GET "http://localhost:5265/api/xssdemo/health"

# Test vulnerable endpoint
curl -X POST "http://localhost:5265/api/xssdemo/vulnerable" \
  -H "Content-Type: application/json" \
  -d '{"authorId":"test","text":"<script>alert(\"XSS\")</script>"}'

# Test safe strict endpoint
curl -X POST "http://localhost:5265/api/xssdemo/safe-strict" \
  -H "Content-Type: application/json" \
  -d '{"authorId":"test","text":"<script>alert(\"XSS\")</script><p>Safe <strong>content</strong></p>"}'

# Test payload results
curl -X GET "http://localhost:5265/api/xssdemo/test-payloads"
```

## Key Improvements Made

### 1. Enhanced XSS Controller
- **Multiple sanitization levels**: Strict (removes all HTML) and Rich-text (allows safe formatting)
- **Input validation**: Length limits, format validation, and data annotations
- **Detailed responses**: Shows original vs sanitized content
- **Test endpoints**: Built-in payload testing

### 2. Security Headers Middleware
- **X-XSS-Protection**: Browser XSS filtering
- **Content-Security-Policy**: Strict policy preventing script injection
- **X-Content-Type-Options**: Prevents MIME sniffing
- **X-Frame-Options**: Prevents clickjacking
- **Referrer-Policy**: Controls referrer information

### 3. Input Validation
- **Data Annotations**: Required fields, length limits, regex validation
- **Model State Validation**: Automatic validation in controllers
- **Custom Validation**: Additional security checks

### 4. Comprehensive Documentation
- **XSS Attack Prevention Guide**: Complete documentation with examples
- **Attack Payloads**: Real-world examples for testing
- **Prevention Strategies**: Multiple layers of protection

## Security Features Added

1. **Input Sanitization**: HtmlSanitizer with configurable policies
2. **Output Encoding**: Automatic JSON encoding by ASP.NET Core
3. **Content Security Policy**: Strict CSP headers
4. **Input Validation**: Comprehensive validation rules
5. **Security Headers**: Multiple HTTP security headers
6. **Logging**: Suspicious request detection and logging

## Testing the Protection

The application now demonstrates the difference between:
- ❌ **Vulnerable**: Raw HTML storage (dangerous)
- ✅ **Safe Strict**: Complete HTML removal
- ✅ **Safe Rich-Text**: Selective HTML sanitization

Try different XSS payloads to see how the protection works!