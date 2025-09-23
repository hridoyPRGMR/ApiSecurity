namespace ApiSecurity.Entity
{
    public class User : Entity
    {
        public string Username { get; private set; } = string.Empty;
        public string Email { get; private set; } = string.Empty;
        public string Role { get; private set; } = string.Empty;
        public string PasswordHash { get; private set; } = string.Empty;

        public ICollection<Comment> Comments { get; private set; } = [];

        public User(string username, string email, string role = "User", string passwordHash = "hash123")
        {
            Username = username;
            Email = email;
            Role = role;
            PasswordHash = passwordHash;
        }

        // Required for EF Core
        private User() { }
    }
}