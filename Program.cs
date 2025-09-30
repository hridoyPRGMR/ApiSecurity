using System.Threading.RateLimiting;
using ApiSecurity.IServices;
using ApiSecurity.Middlewares;
using ApiSecurity.Repositories;
using ApiSecurity.Services;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.OpenApi.Models;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);

// Config
builder.Configuration.AddJsonFile("appsettings.json", optional: true);

// Database
builder.Services.AddDbContext<AppDbContext>(options =>
{
    options.UseNpgsql(builder.Configuration.GetConnectionString("DefaultConnection"));
});

// Services
builder.Services.AddMemoryCache();
builder.Services.AddSingleton<IIpBlocker, IpBlockerService>();
builder.Services.AddSingleton<IVpnAccessControl, VpnAccessControlService>();

// Rate Limiting
builder.Services.AddRateLimiter(options =>
{
    options.OnRejected = (context, token) =>
    {
        var ip = context.HttpContext.Connection.RemoteIpAddress?.ToString();

        if (!string.IsNullOrEmpty(ip))
        {
            var blocker = context.HttpContext.RequestServices.GetRequiredService<IIpBlocker>();
            blocker.BlockIp(ip, TimeSpan.FromMinutes(2));
        }

        context.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
        return new ValueTask();
    };

    options.AddFixedWindowLimiter("fixed", limiterOptions =>
    {
        limiterOptions.PermitLimit = 5;
        limiterOptions.Window = TimeSpan.FromSeconds(10);
        limiterOptions.QueueLimit = 0; // No queue, immediate rejection
        limiterOptions.QueueProcessingOrder = QueueProcessingOrder.OldestFirst;

        /*
            #Behavior of FixedWindowRateLimiter with queue:
            *First 5 requests → processed immediately. ✅
            *Next 2 requests → go into queue (wait until a slot frees).
            *Any request beyond the queue → rejected → triggers OnRejected.
            *So if you send 5+ requests, the extra requests aren’t rejected immediately; 
            they just get delayed in the queue, which is why BlockIp never fires.
        */
    });
});


// Note: CORS configuration - be careful with AllowAll policy in production
builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowSpecificOrigin", policy =>
    {
        policy.WithOrigins(["http://localhost:5173","http://localhost:4200"])
            .AllowAnyHeader()
            .WithMethods("GET", "POST", "PUT", "DELETE")
            .AllowCredentials();
    });

    // WARNING: AllowAll policy is dangerous for XSS protection!
    // It allows any origin to make requests, which can facilitate XSS attacks
    options.AddPolicy("AllowAll",policy =>
    {
        policy.AllowAnyOrigin()
            .AllowAnyHeader()
            .AllowAnyMethod();
    });
});
/*
    #Key Points about Security Headers:
    *X-XSS-Protection: Enables XSS filtering in older browsers
    *X-Content-Type-Options: Prevents MIME type sniffing
    *X-Frame-Options: Prevents clickjacking attacks
    *Content-Security-Policy: The most important header - defines allowed sources for scripts, styles, etc.
    *Referrer-Policy: Controls how much referrer information is sent
    *These headers work together to create a strong defense against XSS and other attacks
*/

builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-XSRF-TOKEN";
    options.Cookie.Name = "XSRF-TOKEN";
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always; // Require HTTPS
    options.Cookie.HttpOnly = false; // Must be false for JavaScript access in double-submit pattern
});


// Controllers + Swagger
builder.Services.AddControllers()
.AddJsonOptions(options =>
{
    // Configure JSON serialization to be more secure
    options.JsonSerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
    options.JsonSerializerOptions.WriteIndented = true;
    // Prevent potential JSON-based XSS
    options.JsonSerializerOptions.Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping;
});
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
    c.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "API Security - XSS Protection Demo",
        Version = "v1",
        Description = "Example API demonstrating XSS protection techniques (Swashbuckle UI)"
    });
    
    // Add security definitions for better documentation
    c.AddSecurityDefinition("ApiKey", new OpenApiSecurityScheme
    {
        Description = "API Key needed to access the endpoints",
        In = ParameterLocation.Header,
        Name = "X-API-Key",
        Type = SecuritySchemeType.ApiKey
    });
});

builder.Services.AddScoped<IUserRepository, UserRepository>();
builder.Services.AddScoped<ICommentRepository, CommentRepository>();

var app = builder.Build();

// Allow localhost for development testing
if (app.Environment.IsDevelopment())
{
    var vpnService = app.Services.GetRequiredService<IVpnAccessControl>();
    vpnService.AddAllowedIpRange("127.0.0.0/8");  // Allow IPv4 localhost
    vpnService.AddAllowedIpRange("::1/128");       // Allow IPv6 localhost
    
    app.UseSwagger();
    app.UseSwaggerUI(options =>
    {
        options.RoutePrefix = "";
        options.SwaggerEndpoint("/swagger/v1/swagger.json", "API v1");
        options.DocumentTitle = "API Security - XSS Protection Demo";
    });
}

// Security Headers Middleware - Add before other middleware
// Use the dedicated XSS protection middleware
app.UseXssProtection();

app.UseHttpsRedirection();

app.UseCors("AllowSpecificOrigin");

// VPN Access Control - only allow requests from trusted networks/VPN
app.UseMiddleware<VpnAccessMiddleware>();

// run before RateLimiter
app.UseMiddleware<IpBlockerMiddleware>();
app.UseRateLimiter();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllers().RequireRateLimiting("fixed");

app.Run();
