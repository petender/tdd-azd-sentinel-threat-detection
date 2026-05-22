using Microsoft.AspNetCore.Mvc;
using SentinelThreatDetection.Web.Data;
using SentinelThreatDetection.Web.Models;
using SentinelThreatDetection.Web.Services;

namespace SentinelThreatDetection.Web.Controllers;

[ApiController]
[Route("api/[controller]")]
public class TransactionsController : ControllerBase
{
    private readonly SecurityTelemetryService _telemetry;
    private static readonly List<Transaction> _transactions = new(SeedData.Transactions);

    public TransactionsController(SecurityTelemetryService telemetry)
    {
        _telemetry = telemetry;
    }

    [HttpGet]
    public ActionResult<IEnumerable<Transaction>> GetAll([FromQuery] int? accountId = null)
    {
        var results = accountId.HasValue
            ? _transactions.Where(t => t.AccountId == accountId.Value)
            : _transactions.AsEnumerable();
        return Ok(results);
    }

    [HttpGet("{id}")]
    public ActionResult<Transaction> GetById(int id)
    {
        var transaction = _transactions.FirstOrDefault(t => t.Id == id);
        if (transaction is null)
            return NotFound();
        return Ok(transaction);
    }

    [HttpPost]
    public ActionResult<Transaction> Create([FromBody] Transaction transaction)
    {
        transaction.Id = _transactions.Count > 0 ? _transactions.Max(t => t.Id) + 1 : 1;
        transaction.Timestamp = DateTime.UtcNow;
        transaction.ReferenceNumber ??= $"TXN-{DateTime.UtcNow:yyyyMMdd}-{transaction.Id:D3}";
        _transactions.Add(transaction);
        return CreatedAtAction(nameof(GetById), new { id = transaction.Id }, transaction);
    }

    [HttpPut("{id}")]
    public IActionResult Update(int id, [FromBody] Transaction updated)
    {
        var index = _transactions.FindIndex(t => t.Id == id);
        if (index < 0)
            return NotFound();

        updated.Id = id;
        _transactions[index] = updated;
        return NoContent();
    }

    [HttpDelete("{id}")]
    public IActionResult Delete(int id)
    {
        var transaction = _transactions.FirstOrDefault(t => t.Id == id);
        if (transaction is null)
            return NotFound();

        _transactions.Remove(transaction);
        return NoContent();
    }
}
