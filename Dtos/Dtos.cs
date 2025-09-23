namespace ApiSecurity.Dtos
{
    public record ProductDto(string Id, string Name, double Price);

    public record UserDto(string Id, string Username, string Email, string Role);

    public record UserSearchRequest(string Username);

    public record MongoUserDto(string Username, string Email, string Role);

    public record MongoSearchRequest(string Filter);
    public record CreateUpdateCommentDto(string AuthorId,string Text);
}