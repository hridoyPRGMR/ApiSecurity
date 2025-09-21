using ApiSecurity.Dtos;
using ApiSecurity.Entity;
using ApiSecurity.Repositories;
using Microsoft.AspNetCore.Mvc;

namespace ApiSecurity.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class UserController : ControllerBase
    {
        private readonly IUserRepository _userRep;
        public UserController(IUserRepository userRep)
        {
            _userRep = userRep;
        }

        [HttpPost]
        public async Task<User> AddUser(UserDto input)
        {
            var user = new User(input.Username, input.Email,input.Role);
            return await _userRep.AddAsync(user);
        }
    }
}