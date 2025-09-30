using ApiSecurity.Dtos;
using ApiSecurity.Entity;
using ApiSecurity.Repositories;
using Ganss.Xss;
using Microsoft.AspNetCore.Mvc;
using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;

namespace ApiSecurity.Controllers
{
    [ApiController]
    [Route("/api/[controller]")]
    public class XssDemoController : ControllerBase
    {
        private readonly ICommentRepository _commentRepository;
        private readonly HtmlSanitizer _strictSanitizer;
        private readonly HtmlSanitizer _richTextSanitizer;

        public XssDemoController(ICommentRepository commentRepository)
        {
            _commentRepository = commentRepository;
            
            // Strict sanitizer - removes ALL HTML tags and attributes
            _strictSanitizer = new HtmlSanitizer();
            _strictSanitizer.AllowedTags.Clear();
            _strictSanitizer.AllowedAttributes.Clear();
            
            // Rich text sanitizer - allows only safe formatting tags
            _richTextSanitizer = new HtmlSanitizer();
            _richTextSanitizer.AllowedTags.Clear();
            _richTextSanitizer.AllowedTags.Add("p");
            _richTextSanitizer.AllowedTags.Add("br");
            _richTextSanitizer.AllowedTags.Add("strong");
            _richTextSanitizer.AllowedTags.Add("em");
            _richTextSanitizer.AllowedTags.Add("u");
            _richTextSanitizer.AllowedTags.Add("ul");
            _richTextSanitizer.AllowedTags.Add("ol");
            _richTextSanitizer.AllowedTags.Add("li");
            
            _richTextSanitizer.AllowedAttributes.Clear();
            _richTextSanitizer.AllowedAttributes.Add("class");
        }

        // VULNERABLE endpoint: stores raw comment (DON'T use in production)
        // This endpoint demonstrates XSS vulnerability for educational purposes
        [HttpPost("vulnerable")]
        public async Task<IActionResult> PostVulnerable([FromBody] CreateUpdateCommentDto input)
        {
            // ⚠️ DANGEROUS: Saves raw text including any <script>, event handlers, etc.
            // This is intentionally vulnerable for demonstration purposes
            await _commentRepository.AddAsync(new Comment(input.AuthorId, input.Text));
            return Ok(new { 
                message = "⚠️ WARNING: Comment saved WITHOUT sanitization - vulnerable to XSS!",
                originalText = input.Text,
                warning = "This endpoint is intentionally vulnerable. Never use in production!"
            });
        }

        [HttpPost("safe-strict")]
        public async Task<IActionResult> PostSafeStrict([FromBody] CreateUpdateCommentDto input)
        {
            // Validate input
            if (!ModelState.IsValid)
                return BadRequest(ModelState);
                
            // Additional validation
            if (string.IsNullOrWhiteSpace(input.Text))
                return BadRequest("Comment text cannot be empty");
                
            if (input.Text.Length > 1000)
                return BadRequest("Comment text too long (max 1000 characters)");
                
            // Validate AuthorId format
            if (!Regex.IsMatch(input.AuthorId, @"^[a-zA-Z0-9-_]+$"))
                return BadRequest("Invalid AuthorId format");

            // Strip ALL HTML tags and attributes for maximum security
            var cleaned = _strictSanitizer.Sanitize(input.Text);

            await _commentRepository.AddAsync(new Comment(input.AuthorId, cleaned));
            return Ok(new { 
                message = "✅ Comment saved safely with strict sanitization",
                originalText = input.Text,
                cleanedText = cleaned,
                removedContent = input.Text != cleaned ? "Some content was removed for security" : "No changes needed"
            });
        }
        
        [HttpPost("safe-rich-text")]
        public async Task<IActionResult> PostSafeRichText([FromBody] CreateUpdateCommentDto input)
        {
            // Validate input
            if (!ModelState.IsValid)
                return BadRequest(ModelState);
                
            // Additional validation
            if (string.IsNullOrWhiteSpace(input.Text))
                return BadRequest("Comment text cannot be empty");
                
            if (input.Text.Length > 2000) // Allow longer text for rich content
                return BadRequest("Comment text too long (max 2000 characters)");
                
            // Validate AuthorId format
            if (!Regex.IsMatch(input.AuthorId, @"^[a-zA-Z0-9-_]+$"))
                return BadRequest("Invalid AuthorId format");

            // Allow safe HTML formatting tags only
            var cleaned = _richTextSanitizer.Sanitize(input.Text);

            await _commentRepository.AddAsync(new Comment(input.AuthorId, cleaned));
            return Ok(new { 
                message = "✅ Comment saved safely with rich text sanitization",
                originalText = input.Text,
                cleanedText = cleaned,
                allowedTags = string.Join(", ", _richTextSanitizer.AllowedTags),
                removedContent = input.Text != cleaned ? "Some unsafe content was removed" : "No changes needed"
            });
        }


        // Get comments (returns stored HTML/text as-is)
        [HttpGet]
        public async Task<IActionResult> GetComments()
        {
            var comments = await _commentRepository.GetAllAsync();
            return Ok(new {
                message = "Comments retrieved",
                count = comments.Count(),
                comments = comments,
                warning = "⚠️  Frontend must properly escape/sanitize this content before rendering to prevent XSS"
            });
        }
        
        // Test endpoint to demonstrate sanitization effects
        [HttpGet("test-payloads")]
        public IActionResult GetTestPayloads()
        {
            var commonXssPayloads = new[]
            {
                "<script>alert('XSS')</script>",
                "<img src=x onerror=alert('XSS')>",
                "<svg onload=alert('XSS')>",
                "<iframe src=javascript:alert('XSS')></iframe>",
                "<body onload=alert('XSS')>",
                "<div onclick=alert('XSS')>Click me</div>",
                "<style>@import'javascript:alert(\"XSS\")';</style>",
                "<input onfocus=alert('XSS') autofocus>",
                "javascript:alert('XSS')",
                "<p>Safe content with <strong>formatting</strong></p>",
                "<script>document.cookie='stolen='+document.cookie</script>",
                "<img src=\"data:text/html,<script>alert('XSS')</script>\">"
            };

            var results = commonXssPayloads.Select(payload => new
            {
                original = payload,
                strictSanitized = _strictSanitizer.Sanitize(payload),
                richTextSanitized = _richTextSanitizer.Sanitize(payload),
                isSafe = _strictSanitizer.Sanitize(payload) == payload
            }).ToArray();

            return Ok(new {
                message = "XSS payload sanitization test results",
                testPayloads = results,
                summary = new {
                    totalPayloads = commonXssPayloads.Length,
                    safePayloads = results.Count(r => r.isSafe),
                    dangerousPayloads = results.Count(r => !r.isSafe)
                }
            });
        }
        
        // Health check endpoint
        [HttpGet("health")]
        public IActionResult GetHealth()
        {
            return Ok(new {
                status = "healthy",
                sanitizerConfig = new {
                    strictSanitizerAllowedTags = _strictSanitizer.AllowedTags.Count,
                    richTextSanitizerAllowedTags = _richTextSanitizer.AllowedTags.Count,
                    allowedRichTextTags = string.Join(", ", _richTextSanitizer.AllowedTags)
                },
                endpoints = new[] {
                    "POST /api/xssdemo/vulnerable - ⚠️  Intentionally vulnerable (for testing)",
                    "POST /api/xssdemo/safe-strict - ✅ Strips all HTML",
                    "POST /api/xssdemo/safe-rich-text - ✅ Allows safe formatting",
                    "GET /api/xssdemo - Returns all comments",
                    "GET /api/xssdemo/test-payloads - Test sanitization",
                    "GET /api/xssdemo/health - This endpoint"
                }
            });
        }
    }
}