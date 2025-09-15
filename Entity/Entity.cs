namespace ApiSecurity.Entity
{
    public class Entity
    {
        public string Id { get; private set; } = GenerateId();
        public DateTime CreationTime { get; private set; } = DateTime.UtcNow;

        private static string GenerateId()
        {
            var random = new Random();

            string timePart = DateTime.Now.ToString("HHmmss");

            string randomPart = "";
            for (int i = 0; i < 6; i++)
            {
                randomPart += random.Next(0, 10);
            }
            return timePart + randomPart;
        }
    }
}