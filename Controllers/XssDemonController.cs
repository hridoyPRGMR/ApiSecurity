using ApiSecurity.Dtos;
using ApiSecurity.Entity;
using ApiSecurity.Repositories;
using Ganss.Xss;
using Microsoft.AspNetCore.Mvc;

namespace ApiSecurity.Controllers
{
    [ApiController]
    [Route("/api/[controller]")]
    public class XssDemoController : ControllerBase
    {

        private readonly ICommentRepository _commentRepository;
        private readonly HtmlSanitizer _sanitizer;

        public XssDemoController(ICommentRepository commentRepository)
        {
            _commentRepository = commentRepository;
            _sanitizer = new HtmlSanitizer(); // default removes scripts, event handlers, dangerous attributes
                                              // Optionally allow a small set of tags:
                                              // _sanitizer.AllowedTags.Add("b"); _sanitizer.AllowedTags.Add("i");
        }

        // VULNERABLE endpoint: stores raw comment (DON'T use in production)
        [HttpPost("vulnerable")]
        public async Task<IActionResult> PostVulnerable([FromBody] CreateUpdateCommentDto input)
        {
            // Saves raw text including any <script> etc.
            await _commentRepository.AddAsync(new Comment(input.AuthorId, input.Text));
            return Ok();
        }

        [HttpPost("safe")]
        public async Task<IActionResult> PostSafe([FromBody] CreateUpdateCommentDto input)
        {
            _sanitizer.AllowedTags.Clear();
            _sanitizer.AllowedAttributes.Clear();

            var cleaned = _sanitizer.Sanitize(input.Text);

            await _commentRepository.AddAsync(new Comment(input.AuthorId, cleaned));
            return Ok();
        }


        // Get comments (returns stored HTML/text as-is)
        [HttpGet]
        public async Task<IActionResult> Get()
        {
            return Ok(await _commentRepository.GetAllAsync());
        }
    }
}