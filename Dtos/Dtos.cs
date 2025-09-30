using System.ComponentModel.DataAnnotations;

namespace ApiSecurity.Dtos
{
    public record ProductDto(string Id, string Name, double Price);

    public record UserDto(string Id, string Username, string Email, string Role);

    public record UserSearchRequest(string Username);

    public record MongoUserDto(string Username, string Email, string Role);

    public record MongoSearchRequest(string Filter);
    
    /// <summary>
    /// DTO for creating or updating comments with XSS protection validation
    /// </summary>
    public record CreateUpdateCommentDto
    (
        [Required(ErrorMessage = "AuthorId is required")]
        [StringLength(50, MinimumLength = 1, ErrorMessage = "AuthorId must be between 1 and 50 characters")]
        [RegularExpression(@"^[a-zA-Z0-9._-]+$", ErrorMessage = "AuthorId can only contain letters, numbers, dots, underscores, and hyphens")]
        string AuthorId,
        
        [Required(ErrorMessage = "Text is required")]
        [StringLength(2000, MinimumLength = 1, ErrorMessage = "Text must be between 1 and 2000 characters")]
        string Text
    );
}