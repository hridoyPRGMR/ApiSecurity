namespace ApiSecurity.IServices
{
    public interface IIpBlocker
    {
        void BlockIp(string ipAddress, TimeSpan duration);
        bool IsBlocked(string ipAddress);
    }
}