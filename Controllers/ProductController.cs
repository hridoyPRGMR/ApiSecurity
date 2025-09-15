using ApiSecurity.Dtos;
using Microsoft.AspNetCore.Mvc;

namespace ApiSecurity.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class ProductController : ControllerBase
    {
        [HttpGet]
        public Task<ProductDto> GetProduct()
        {
            return Task.FromResult(new ProductDto("372465783", "Mango", 120.55));
        }

    }
}