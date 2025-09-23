namespace ApiSecurity.Entity
{
    public class Comment : Entity
    {
        public string AuthorId { get; private set; }
        public User Author { get; private set; }
        public string Text { get; private set; }

        public Comment(string authorId, string text)
        {
            AuthorId = authorId;
            Text = text;
        }
    }
}