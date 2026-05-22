using Microsoft.AspNetCore.Mvc;
using SentinelThreatDetection.Web.Data;
using SentinelThreatDetection.Web.Models;
using SentinelThreatDetection.Web.Services;

namespace SentinelThreatDetection.Web.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AccountsController : ControllerBase
{
    private readonly SecurityTelemetryService _telemetry;
    private static readonly List<Account> _accounts = new(SeedData.Accounts);

    public AccountsController(SecurityTelemetryService telemetry)
    {
        _telemetry = telemetry;
    }

    [HttpGet]
    public ActionResult<IEnumerable<Account>> GetAll([FromQuery] int? customerId = null)
    {
        var results = customerId.HasValue
            ? _accounts.Where(a => a.CustomerId == customerId.Value)
            : _accounts.AsEnumerable();
        return Ok(results);
    }

    [HttpGet("{id}")]
    public ActionResult<Account> GetById(int id)
    {
        var account = _accounts.FirstOrDefault(a => a.Id == id);
        if (account is null)
            return NotFound();
        return Ok(account);
    }

    [HttpPost]
    public ActionResult<Account> Create([FromBody] Account account)
    {
        account.Id = _accounts.Count > 0 ? _accounts.Max(a => a.Id) + 1 : 1;
        account.OpenedAt = DateTime.UtcNow;
        _accounts.Add(account);
        return CreatedAtAction(nameof(GetById), new { id = account.Id }, account);
    }

    [HttpPut("{id}")]
    public IActionResult Update(int id, [FromBody] Account updated)
    {
        var index = _accounts.FindIndex(a => a.Id == id);
        if (index < 0)
            return NotFound();

        updated.Id = id;
        _accounts[index] = updated;
        return NoContent();
    }

    [HttpDelete("{id}")]
    public IActionResult Delete(int id)
    {
        var account = _accounts.FirstOrDefault(a => a.Id == id);
        if (account is null)
            return NotFound();

        _accounts.Remove(account);
        return NoContent();
    }
}
