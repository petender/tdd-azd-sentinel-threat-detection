using Microsoft.ApplicationInsights;

namespace SentinelThreatDetection.Web.Services;

public class SecurityTelemetryService
{
    private readonly TelemetryClient _telemetry;

    public SecurityTelemetryService(TelemetryClient telemetryClient)
    {
        _telemetry = telemetryClient;
    }

    public void TrackFailedAuth(string sourceIp, string requestPath, string userAgent, string details)
    {
        _telemetry.TrackEvent("SecurityEvent_FailedAuth", new Dictionary<string, string>
        {
            ["SourceIP"] = sourceIp,
            ["RequestPath"] = requestPath,
            ["UserAgent"] = userAgent,
            ["ThreatType"] = "FailedAuthentication",
            ["Severity"] = "Medium",
            ["Details"] = details
        });
    }

    public void TrackSuspiciousInput(string sourceIp, string requestPath, string userAgent, string threatType, string details)
    {
        _telemetry.TrackEvent("SecurityEvent_SuspiciousInput", new Dictionary<string, string>
        {
            ["SourceIP"] = sourceIp,
            ["RequestPath"] = requestPath,
            ["UserAgent"] = userAgent,
            ["ThreatType"] = threatType,
            ["Severity"] = "High",
            ["Details"] = details
        });
    }

    public void TrackRateLimit(string sourceIp, string requestPath, string userAgent, int requestCount, int windowSeconds)
    {
        _telemetry.TrackEvent("SecurityEvent_RateLimit", new Dictionary<string, string>
        {
            ["SourceIP"] = sourceIp,
            ["RequestPath"] = requestPath,
            ["UserAgent"] = userAgent,
            ["ThreatType"] = "RateLimitExceeded",
            ["Severity"] = "Medium",
            ["Details"] = $"IP {sourceIp} made {requestCount} requests in {windowSeconds}s window"
        });
    }

    public void TrackUnauthorizedAccess(string sourceIp, string requestPath, string userAgent, string details)
    {
        _telemetry.TrackEvent("SecurityEvent_UnauthorizedAccess", new Dictionary<string, string>
        {
            ["SourceIP"] = sourceIp,
            ["RequestPath"] = requestPath,
            ["UserAgent"] = userAgent,
            ["ThreatType"] = "UnauthorizedAccess",
            ["Severity"] = "High",
            ["Details"] = details
        });
    }

    public void TrackAnomalousPattern(string sourceIp, string requestPath, string userAgent, string patternType, string details)
    {
        _telemetry.TrackEvent("SecurityEvent_AnomalousPattern", new Dictionary<string, string>
        {
            ["SourceIP"] = sourceIp,
            ["RequestPath"] = requestPath,
            ["UserAgent"] = userAgent,
            ["ThreatType"] = patternType,
            ["Severity"] = "Medium",
            ["Details"] = details
        });
    }
}
