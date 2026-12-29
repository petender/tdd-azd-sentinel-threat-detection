using SentinelThreatDetection.Web.Middleware;
using SentinelThreatDetection.Web.Services;
using Azure.Identity;

var builder = WebApplication.CreateBuilder(args);

// Application Insights — reads APPLICATIONINSIGHTS_CONNECTION_STRING from environment
builder.Services.AddApplicationInsightsTelemetry(options => options.Credential = new DefaultAzureCredential());

builder.Services.AddSingleton<SecurityTelemetryService>();

builder.Services.AddControllers();

builder.Services.AddOpenApi("v1", options =>
{
    options.AddDocumentTransformer((document, context, ct) =>
    {
        document.Info.Title = "Sentinel Threat Detection — Finance API";
        document.Info.Version = "v1";
        document.Info.Description =
            "A Finance demo API that generates security telemetry (failed auth, rate limiting, " +
            "suspicious input detection) feeding into Microsoft Sentinel via Application Insights.";
        return Task.CompletedTask;
    });
});

var app = builder.Build();

app.UseMiddleware<RateLimitingMiddleware>();
app.UseMiddleware<SecurityMonitoringMiddleware>();

app.MapOpenApi();

app.UseSwaggerUI(c =>
{
    c.SwaggerEndpoint("/openapi/v1.json", "Finance Security Telemetry API v1");
    c.RoutePrefix = "swagger";
});

app.MapGet("/health", () => Results.Ok(new { status = "Healthy", timestamp = DateTime.UtcNow }))
    .ExcludeFromDescription();

// Redirect root to Swagger UI
app.MapGet("/", () => Results.Redirect("/swagger")).ExcludeFromDescription();

app.MapControllers();

app.Run();
