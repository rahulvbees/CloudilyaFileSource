using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

// JWT settings from appsettings.json -> "JwtSection"
builder.Services.Configure<JwtSection>(builder.Configuration.GetSection("JwtSection"));
var jwtSection = builder.Configuration.GetSection("JwtSection").Get<JwtSection>();

// CORS: allow *.beessoftware.cloud and localhost origins
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        policy.SetIsOriginAllowed(origin =>
        {
            if (Uri.TryCreate(origin, UriKind.Absolute, out var uri))
            {
                if (uri.Host.EndsWith(".beessoftware.cloud") || uri.Host == "beessoftware.cloud")
                    return true;

                if (uri.Host == "localhost" || uri.Host.EndsWith(".localhost"))
                    return true;
            }
            return false;
        })
        .AllowAnyHeader()
        .AllowAnyMethod()
        .AllowCredentials();
    });
});

// JWT Bearer authentication
builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
})
.AddJwtBearer(options =>
{
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidateAudience = true,
        ValidateIssuerSigningKey = true,
        ValidateLifetime = true,
        ValidIssuer = jwtSection!.Issuer,
        ValidAudience = jwtSection.Audience,
        IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtSection.Key!)),
        ClockSkew = TimeSpan.Zero
    };
});

var app = builder.Build();

// The ERP page (https://<grp>.beessoftware.cloud) calls this server on the college's local
// network. Chrome asks first with a preflight carrying Access-Control-Request-Private-Network
// and blocks the call unless we answer "true". Must run before UseCors, which ends preflights.
app.Use(async (context, next) =>
{
    if (HttpMethods.IsOptions(context.Request.Method) &&
        context.Request.Headers.ContainsKey("Access-Control-Request-Private-Network"))
    {
        context.Response.OnStarting(() =>
        {
            context.Response.Headers["Access-Control-Allow-Private-Network"] = "true";
            return Task.CompletedTask;
        });
    }
    await next();
});

app.UseCors();

// GET /?path=<url-encoded local file path>  -> streams the local file back as PDF (JWT required)
app.MapGet("/", async (HttpContext context) =>
{
    try
    {
        string? filePath = context.Request.Query["path"];

        if (string.IsNullOrWhiteSpace(filePath))
        {
            context.Response.StatusCode = 400;
            await context.Response.WriteAsync("Error: Path parameter is required");
            return;
        }

        string decodedPath = Uri.UnescapeDataString(filePath);
        Console.WriteLine("Requested file: " + decodedPath);

        if (!File.Exists(decodedPath))
        {
            context.Response.StatusCode = 404;
            await context.Response.WriteAsync("Error: File not found: " + decodedPath);
            return;
        }

        var fileInfo = new FileInfo(decodedPath);
        byte[] fileBytes = await File.ReadAllBytesAsync(decodedPath);

        context.Response.ContentType = "application/pdf";
        context.Response.Headers.Append("Content-Disposition", $"inline; filename=\"{fileInfo.Name}\"");
        context.Response.Headers.Append("Content-Length", fileBytes.Length.ToString());

        await context.Response.Body.WriteAsync(fileBytes);
        Console.WriteLine("✅ Serving PDF: " + decodedPath);
    }
    catch (UnauthorizedAccessException)
    {
        context.Response.StatusCode = 403;
        await context.Response.WriteAsync("Error: Access denied to this file");
    }
    catch (Exception ex)
    {
        context.Response.StatusCode = 500;
        await context.Response.WriteAsync("Error: " + ex.Message);
    }
}).RequireAuthorization();

// Health check / ping
app.MapGet("/test", () => "API is running!");

// Replace any 401 response body with the "unauthorized" image
app.Use(async (context, next) =>
{
    await next();

    if (context.Response.StatusCode == 401)
    {
        context.Response.Clear();
        context.Response.StatusCode = 401;
        context.Response.ContentType = "image/png";

        string imagePath = Path.Combine(app.Environment.ContentRootPath, "wwwroot", "images", "unauthorized.jpg");
        if (File.Exists(imagePath))
        {
            byte[] imageBytes = await File.ReadAllBytesAsync(imagePath);
            await context.Response.Body.WriteAsync(imageBytes);
        }
    }
});

app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();

app.Run();
