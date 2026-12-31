using AxCrypt.Authenticator.Fido2.Context;
using AxCrypt.Authenticator.Fido2.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace AxCrypt.Authenticator.Fido2
{
    public class Fido2AuthRepo
    {
        private readonly Fido2AuthDbContext _context;
        private readonly ILogger<Fido2AuthRepo> _logger;

        public Fido2AuthRepo(Fido2AuthDbContext context, ILogger<Fido2AuthRepo> logger)
        {
            _context = context;
            _logger = logger;
        }

        // The ids of the user's active credentials, so an authenticator can't be registered twice.
        public Task<List<byte[]>> GetCredentialIdsAsync(long userId, CancellationToken cancellationToken = default)
        {
            return _context.FIDOAuthenticators
                .AsNoTracking()
                .Where(x => x.UserId == userId && x.Deleted == null)
                .Select(x => x.CredentialId)
                .ToListAsync(cancellationToken);
        }

        public Task<List<FIDOAuthenticator>> GetActiveAsync(long userId, CancellationToken cancellationToken = default)
        {
            return _context.FIDOAuthenticators
                .AsNoTracking()
                .Where(x => x.UserId == userId && x.Deleted == null)
                .OrderBy(x => x.Created)
                .ToListAsync(cancellationToken);
        }

        // Tracked, so changes to it are saved by SaveAsync. Matching on userId too stops one user from using another user's credential.
        public Task<FIDOAuthenticator?> FindActiveAsync(long userId, byte[] credentialId, CancellationToken cancellationToken = default)
        {
            return _context.FIDOAuthenticators
                .FirstOrDefaultAsync(x => x.CredentialId == credentialId && x.UserId == userId && x.Deleted == null, cancellationToken);
        }

        // Tracked, like the method above.
        public Task<FIDOAuthenticator?> FindActiveAsync(long userId, int id, CancellationToken cancellationToken = default)
        {
            return _context.FIDOAuthenticators
                .FirstOrDefaultAsync(x => x.Id == id && x.UserId == userId && x.Deleted == null, cancellationToken);
        }

        // Includes removed credentials, because the id is unique in the whole table.
        public Task<bool> CredentialIdExistsAsync(byte[] credentialId, CancellationToken cancellationToken = default)
        {
            return _context.FIDOAuthenticators.AnyAsync(x => x.CredentialId == credentialId, cancellationToken);
        }

        public async Task<bool> AddAsync(FIDOAuthenticator authenticator, CancellationToken cancellationToken = default)
        {
            try
            {
                _context.FIDOAuthenticators.Add(authenticator);
                return await _context.SaveChangesAsync(cancellationToken) > 0;
            }
            catch (DbUpdateException ex)
            {
                _logger.LogError(ex, "Failed to save the authenticator for user {UserId}", authenticator.UserId);
                return false;
            }
        }

        public async Task<bool> SaveAsync(CancellationToken cancellationToken = default)
        {
            try
            {
                return await _context.SaveChangesAsync(cancellationToken) > 0;
            }
            catch (DbUpdateException ex)
            {
                _logger.LogError(ex, "Failed to save the changes to an authenticator");
                return false;
            }
        }
    }
}
