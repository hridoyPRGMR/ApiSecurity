using ApiSecurity.Entity;

namespace ApiSecurity.Repositories
{
    public class CommentRepository : Repository<Comment>, ICommentRepository
    {
        public CommentRepository(AppDbContext context) : base(context){}
    }
}