using System.Threading.RateLimiting;
using ApiSecurity.IServices;
using ApiSecurity.Middlewares;
using ApiSecurity.Repositories;
using ApiSecurity.Services;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.OpenApi.Models;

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


// Cors
builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowSpecificOrigin", policy =>
    {
        policy.WithOrigins(["http://localhost:5173","http://localhost:4200"])
            .AllowAnyHeader()
            .WithMethods("GET", "POST", "PUT", "DELETE")
            .AllowCredentials();
    });

    options.AddPolicy("AllowAll",policy =>
    {
        policy.AllowAnyOrigin()
            .AllowAnyHeader()
            .AllowAnyMethod();
    });
});
/*
    #Key Points
    *CORS must come before your middleware that can short-circuit requests (like IP blocking) 
    so the response still contains the CORS headers.
    *If you put UseCors after IpBlockerMiddleware, blocked requests will not include CORS headers,
    causing browser errors.
    *Swagger works fine because CORS headers are already applied. 
*/

builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-XSRF-TOKEN";
    options.Cookie.Name = "XSRF-TOKEN";
    options.Cookie.SameSite = SameSiteMode.Strict;
});


// Controllers + Swagger
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
    c.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "API Security",
        Version = "v1",
        Description = "Example API (Swashbuckle UI)"
    });
});

builder.Services.AddScoped<IUserRepository, UserRepository>();
builder.Services.AddScoped<ICommentRepository, CommentRepository>();

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI(options =>
    {
        options.RoutePrefix = "";
        options.SwaggerEndpoint("/swagger/v1/swagger.json", "API v1");
    });
}

app.UseHttpsRedirection();

app.UseCors("AllowSpecificOrigin");

// run before RateLimiter
app.UseMiddleware<IpBlockerMiddleware>();
app.UseRateLimiter();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllers().RequireRateLimiting("fixed");

app.Run();
