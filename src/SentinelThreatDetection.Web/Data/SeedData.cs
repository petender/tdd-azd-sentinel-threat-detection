using System.Text.Json;
using SentinelThreatDetection.Web.Models;

namespace SentinelThreatDetection.Web.Data;

public class SeedData
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    private static List<Customer>? _customers;
    private static List<Account>? _accounts;
    private static List<Transaction>? _transactions;

    public static List<Customer> Customers => _customers ??= LoadJson<Customer>("customers.json");
    public static List<Account> Accounts => _accounts ??= LoadJson<Account>("accounts.json");
    public static List<Transaction> Transactions => _transactions ??= LoadJson<Transaction>("transactions.json");

    private static List<T> LoadJson<T>(string filename)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "SeedData", filename);
        if (!File.Exists(path))
            return [];

        var json = File.ReadAllText(path);
        return JsonSerializer.Deserialize<List<T>>(json, JsonOptions) ?? [];
    }
}
