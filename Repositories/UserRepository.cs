using ApiSecurity.Entity;

namespace ApiSecurity.Repositories
{
    public class UserRepository : Repository<User>, IUserRepository
    {
        public UserRepository(AppDbContext context) : base(context){}
    }

}