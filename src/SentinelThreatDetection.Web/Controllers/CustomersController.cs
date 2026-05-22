using Microsoft.AspNetCore.Mvc;
using SentinelThreatDetection.Web.Data;
using SentinelThreatDetection.Web.Models;
using SentinelThreatDetection.Web.Services;

namespace SentinelThreatDetection.Web.Controllers;

[ApiController]
[Route("api/[controller]")]
public class CustomersController : ControllerBase
{
    private readonly SecurityTelemetryService _telemetry;
    private static readonly List<Customer> _customers = new(SeedData.Customers);

    public CustomersController(SecurityTelemetryService telemetry)
    {
        _telemetry = telemetry;
    }

    [HttpGet]
    public ActionResult<IEnumerable<Customer>> GetAll()
    {
        return Ok(_customers);
    }

    [HttpGet("{id}")]
    public ActionResult<Customer> GetById(int id)
    {
        var customer = _customers.FirstOrDefault(c => c.Id == id);
        if (customer is null)
            return NotFound();
        return Ok(customer);
    }

    [HttpPost]
    public ActionResult<Customer> Create([FromBody] Customer customer)
    {
        customer.Id = _customers.Count > 0 ? _customers.Max(c => c.Id) + 1 : 1;
        customer.CreatedAt = DateTime.UtcNow;
        _customers.Add(customer);
        return CreatedAtAction(nameof(GetById), new { id = customer.Id }, customer);
    }

    [HttpPut("{id}")]
    public IActionResult Update(int id, [FromBody] Customer updated)
    {
        var index = _customers.FindIndex(c => c.Id == id);
        if (index < 0)
            return NotFound();

        updated.Id = id;
        _customers[index] = updated;
        return NoContent();
    }

    [HttpDelete("{id}")]
    public IActionResult Delete(int id)
    {
        var customer = _customers.FirstOrDefault(c => c.Id == id);
        if (customer is null)
            return NotFound();

        _customers.Remove(customer);
        return NoContent();
    }
}
