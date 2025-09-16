using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Mvc;

namespace ApiSecurity.Controllers
{
    [ApiController]
    [Route("api/antiforgery")]
    public class AntiforgeryController : ControllerBase
    {
        private readonly IAntiforgery _antiforgery;

        public AntiforgeryController(IAntiforgery antiforgery) => _antiforgery = antiforgery;

        // Call this once on app load (SPA will fetch it)
        [HttpGet("token")]
        public IActionResult GetToken()
        {
            var tokens = _antiforgery.GetAndStoreTokens(HttpContext);
            // returns the token value to the SPA (also sets cookie)
            return Ok(new { token = tokens.RequestToken });
        }

        // Example protected endpoint
        [HttpPost("transfer")]
        public async Task<IActionResult> Transfer([FromBody] TransferModel req)
        {
            await _antiforgery.ValidateRequestAsync(HttpContext);
            return Ok(new { Status = "Transferred", To = req.ToAccount, Amount = req.Amount });
        }

    }

    public record TransferModel(string ToAccount, decimal Amount);
}