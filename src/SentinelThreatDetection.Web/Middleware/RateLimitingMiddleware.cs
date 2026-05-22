using System.Collections.Concurrent;
using SentinelThreatDetection.Web.Services;

namespace SentinelThreatDetection.Web.Middleware;

public class RateLimitingMiddleware
{
    private readonly RequestDelegate _next;
    private readonly SecurityTelemetryService _telemetry;
    private readonly ILogger<RateLimitingMiddleware> _logger;

    private static readonly ConcurrentDictionary<string, RequestCounter> _counters = new();
    private const int MaxRequestsPerWindow = 100;
    private const int WindowSeconds = 60;

    public RateLimitingMiddleware(RequestDelegate next, SecurityTelemetryService telemetry, ILogger<RateLimitingMiddleware> logger)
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

        var counter = _counters.GetOrAdd(sourceIp, _ => new RequestCounter());
        var currentCount = counter.Increment(WindowSeconds);

        if (currentCount > MaxRequestsPerWindow)
        {
            _logger.LogWarning("Rate limit exceeded by {SourceIP}: {Count} requests in {Window}s", sourceIp, currentCount, WindowSeconds);
            _telemetry.TrackRateLimit(sourceIp, requestPath, userAgent, currentCount, WindowSeconds);
        }

        await _next(context);
    }

    private sealed class RequestCounter
    {
        private int _count;
        private DateTime _windowStart = DateTime.UtcNow;
        private readonly Lock _lock = new();

        public int Increment(int windowSeconds)
        {
            lock (_lock)
            {
                var now = DateTime.UtcNow;
                if ((now - _windowStart).TotalSeconds > windowSeconds)
                {
                    _count = 0;
                    _windowStart = now;
                }
                return ++_count;
            }
        }
    }
}
