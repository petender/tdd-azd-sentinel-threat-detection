using Microsoft.AspNetCore.Mvc;
using SentinelThreatDetection.Web.Services;

namespace SentinelThreatDetection.Web.Controllers;

/// <summary>
/// Admin endpoint that requires API key auth — unauthorized attempts are logged for Sentinel.
/// </summary>
[ApiController]
[Route("api/admin")]
public class AdminController : ControllerBase
{
    private readonly SecurityTelemetryService _telemetry;
    private const string ApiKeyHeader = "X-Api-Key";

    public AdminController(SecurityTelemetryService telemetry)
    {
        _telemetry = telemetry;
    }

    [HttpGet("status")]
    public IActionResult GetStatus()
    {
        if (!IsAuthorized())
        {
            var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var userAgent = Request.Headers.UserAgent.ToString();
            _telemetry.TrackFailedAuth(sourceIp, "/api/admin/status", userAgent,
                "Missing or invalid API key for admin endpoint");
            return Unauthorized(new { error = "Valid API key required" });
        }

        return Ok(new
        {
            status = "healthy",
            uptime = Environment.TickCount64 / 1000,
            timestamp = DateTime.UtcNow
        });
    }

    [HttpGet("metrics")]
    public IActionResult GetMetrics()
    {
        if (!IsAuthorized())
        {
            var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var userAgent = Request.Headers.UserAgent.ToString();
            _telemetry.TrackFailedAuth(sourceIp, "/api/admin/metrics", userAgent,
                "Missing or invalid API key for admin metrics endpoint");
            return Unauthorized(new { error = "Valid API key required" });
        }

        return Ok(new
        {
            totalCustomers = Data.SeedData.Customers.Count,
            totalAccounts = Data.SeedData.Accounts.Count,
            totalTransactions = Data.SeedData.Transactions.Count,
            timestamp = DateTime.UtcNow
        });
    }

    private bool IsAuthorized()
    {
        if (!Request.Headers.TryGetValue(ApiKeyHeader, out var apiKey))
            return false;

        var configuredKey = HttpContext.RequestServices
            .GetRequiredService<IConfiguration>()
            .GetValue<string>("AdminApiKey");

        return !string.IsNullOrEmpty(configuredKey) &&
               string.Equals(apiKey, configuredKey, StringComparison.Ordinal);
    }
}
