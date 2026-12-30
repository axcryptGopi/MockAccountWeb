namespace axcrypt.yubikey.registration.Repository.Providers.Interface
{
    public interface IAccountWebRepo
    {
        Task<long> GetUserIdAsync(string userEmail, CancellationToken cancellationToken = default);
        Task<bool> HasActiveBusinessPlanAsync(string userEmail, CancellationToken cancellationToken = default);
    }
}
