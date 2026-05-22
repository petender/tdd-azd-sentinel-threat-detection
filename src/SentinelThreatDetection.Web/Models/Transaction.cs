namespace SentinelThreatDetection.Web.Models;

public class Transaction
{
    public int Id { get; set; }
    public int AccountId { get; set; }
    public string TransactionType { get; set; } = string.Empty;
    public decimal Amount { get; set; }
    public string Currency { get; set; } = "USD";
    public string Description { get; set; } = string.Empty;
    public string Status { get; set; } = "Completed";
    public DateTime Timestamp { get; set; }
    public string? ReferenceNumber { get; set; }
}
