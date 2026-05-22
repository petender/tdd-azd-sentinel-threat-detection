using System.Text.RegularExpressions;
using SentinelThreatDetection.Web.Services;

namespace SentinelThreatDetection.Web.Middleware;

public partial class SecurityMonitoringMiddleware
{
    private readonly RequestDelegate _next;
    private readonly SecurityTelemetryService _telemetry;
    private readonly ILogger<SecurityMonitoringMiddleware> _logger;

    // Precompiled patterns for suspicious input detection
    [GeneratedRegex(@"('|\b)(OR|AND)\s+\d+=\d+|UNION\s+(ALL\s+)?SELECT|DROP\s+TABLE|INSERT\s+INTO|DELETE\s+FROM|UPDATE\s+\w+\s+SET|EXEC(\s+|\()|xp_cmdshell", RegexOptions.IgnoreCase)]
    private static partial Regex SqlInjectionPattern();

    [GeneratedRegex(@"<script[\s>]|javascript\s*:|on(error|load|click|mouseover)\s*=|<iframe|<object|<embed|eval\s*\(", RegexOptions.IgnoreCase)]
    private static partial Regex XssPattern();

    [GeneratedRegex(@"\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.%2e/|%2e\.\.", RegexOptions.IgnoreCase)]
    private static partial Regex PathTraversalPattern();

    public SecurityMonitoringMiddleware(RequestDelegate next, SecurityTelemetryService telemetry, ILogger<SecurityMonitoringMiddleware> logger)
    {
        _next = next;
        _telemetry = telemetry;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var sourceIp = context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var requestPath = context.Request.Path.ToString();
        var userAgent = context.Request.Headers.UserAgent.ToString();
        var queryString = context.Request.QueryString.ToString();

        InspectForSuspiciousInput(sourceIp, requestPath, userAgent, queryString);

        DetectAccountEnumeration(sourceIp, requestPath, userAgent);

        await _next(context);

        DetectUnauthorizedAdminAccess(context, sourceIp, requestPath, userAgent);
    }

    private void InspectForSuspiciousInput(string sourceIp, string requestPath, string userAgent, string queryString)
    {
        if (string.IsNullOrEmpty(queryString))
            return;

        if (SqlInjectionPattern().IsMatch(queryString))
        {
            _logger.LogWarning("SQL injection pattern detected from {SourceIP} on {Path}", sourceIp, requestPath);
            _telemetry.TrackSuspiciousInput(sourceIp, requestPath, userAgent, "SQLInjection",
                $"SQL injection pattern detected in query string");
        }

        if (XssPattern().IsMatch(queryString))
        {
            _logger.LogWarning("XSS pattern detected from {SourceIP} on {Path}", sourceIp, requestPath);
            _telemetry.TrackSuspiciousInput(sourceIp, requestPath, userAgent, "XSS",
                $"XSS pattern detected in query string");
        }

        if (PathTraversalPattern().IsMatch(queryString))
        {
            _logger.LogWarning("Path traversal pattern detected from {SourceIP} on {Path}", sourceIp, requestPath);
            _telemetry.TrackSuspiciousInput(sourceIp, requestPath, userAgent, "PathTraversal",
                $"Path traversal pattern detected in query string");
        }
    }

    // Track sequential access to /api/accounts/1, /api/accounts/2, etc. from same IP
    private static readonly Dictionary<string, List<(string Path, DateTime Time)>> _enumerationTracker = new();
    private static readonly Lock _enumerationLock = new();

    private void DetectAccountEnumeration(string sourceIp, string requestPath, string userAgent)
    {
        if (!requestPath.StartsWith("/api/accounts/", StringComparison.OrdinalIgnoreCase) &&
            !requestPath.StartsWith("/api/customers/", StringComparison.OrdinalIgnoreCase))
            return;

        lock (_enumerationLock)
        {
            var now = DateTime.UtcNow;
            if (!_enumerationTracker.TryGetValue(sourceIp, out var entries))
            {
                entries = [];
                _enumerationTracker[sourceIp] = entries;
            }

            entries.RemoveAll(e => now - e.Time > TimeSpan.FromMinutes(2));
            entries.Add((requestPath, now));

            // Flag if same IP accesses 5+ different entity IDs within 2 minutes
            var distinctPaths = entries.Select(e => e.Path).Distinct().Count();
            if (distinctPaths >= 5)
            {
                _logger.LogWarning("Account enumeration pattern detected from {SourceIP}: {Count} distinct paths", sourceIp, distinctPaths);
                _telemetry.TrackAnomalousPattern(sourceIp, requestPath, userAgent, "AccountEnumeration",
                    $"Accessed {distinctPaths} distinct entity paths within 2 minutes");
                entries.Clear();
            }
        }
    }

    private void DetectUnauthorizedAdminAccess(HttpContext context, string sourceIp, string requestPath, string userAgent)
    {
        if (!requestPath.StartsWith("/api/admin", StringComparison.OrdinalIgnoreCase))
            return;

        if (context.Response.StatusCode is 401 or 403)
        {
            _logger.LogWarning("Unauthorized admin access attempt from {SourceIP} on {Path}", sourceIp, requestPath);
            _telemetry.TrackUnauthorizedAccess(sourceIp, requestPath, userAgent,
                $"Unauthorized attempt to access admin endpoint (HTTP {context.Response.StatusCode})");
        }
    }
}
