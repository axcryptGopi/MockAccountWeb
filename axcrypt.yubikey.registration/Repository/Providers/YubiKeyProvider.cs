using axcrypt.yubikey.registration.Repository.Context;
using axcrypt.yubikey.registration.Repository.DataModel;
using axcrypt.yubikey.registration.Repository.Providers.Interface;
using Microsoft.EntityFrameworkCore;
using Microsoft.VisualBasic;
using System.Buffers.Text;

namespace axcrypt.yubikey.registration.Repository.Providers
{
    public sealed class YubiKeyProvider : IYubiKeyProvider
    {
        private readonly IAccountWebRepo _accountWebRepo = null;
        private readonly AppDBContext _context;
        private readonly ILogger<YubiKeyProvider> _logger;

        public YubiKeyProvider(AppDBContext context, ILogger<YubiKeyProvider> logger)
        {
            _context = context;
            _logger = logger;
            _accountWebRepo = new AccountWebProvider();
        }



        public async Task<bool> HasActiveBusinessPlanAsync(string userEmail, CancellationToken cancellationToken = default)
        {
            return await _accountWebRepo.HasActiveBusinessPlanAsync(userEmail, cancellationToken);
        }

        public async Task<string?> GetActivePrivatePlanAsync(string userEmail, CancellationToken cancellationToken = default)
        {
            string normalised = userEmail.Trim().ToLowerInvariant();

            PrivateSubscriptionDAO? latest = await _context.PrivateSubscriptions
                .AsNoTracking()
                .Where(x => x.Email == normalised && x.Deleted == null)
                .OrderByDescending(x => x.ExpirationTimeUtc)
                .FirstOrDefaultAsync(cancellationToken);

            return latest != null && latest.ExpirationTimeUtc > DateTime.UtcNow ? latest.Level : null;
        }

        public Task<List<byte[]>> GetCredentialIdsAsync(long userId, CancellationToken cancellationToken = default)
        {
            return _context.UserYubiKeyCredentials
                .AsNoTracking()
                .Where(x => x.UserId == userId && x.Deleted == null)
                .Select(x => x.CredentialId)
                .ToListAsync(cancellationToken);
        }

        public Task<bool> CredentialIdExistsAsync(byte[] credentialId, CancellationToken cancellationToken = default)
        {
            return _context.UserYubiKeyCredentials
                .AnyAsync(x => x.CredentialId == credentialId, cancellationToken);
        }

        // Matched by email as the DB API does; userid can still be the old user's after an email change.
        public Task<UserAccountsDAO?> GetPassphraseRecordAsync(string userEmail, string thumbprint, CancellationToken cancellationToken = default)
        {
            string normalised = userEmail.Trim().ToLowerInvariant();

            return _context.UserAccounts
                .AsNoTracking()
                .Where(x => x.User!.ToLower() == normalised && x.Thumbprint == thumbprint && x.CredentialId == null && x.Deleted == null)
                .OrderByDescending(x => x.Created)
                .ThenByDescending(x => x.Id)
                .FirstOrDefaultAsync(cancellationToken);
        }

        public Task<List<string>> GetPrivateKeyCredentialIdsAsync(string userEmail, CancellationToken cancellationToken = default)
        {
            string normalised = userEmail.Trim().ToLowerInvariant();

            return _context.UserAccounts
                .AsNoTracking()
                .Where(x => x.User!.ToLower() == normalised && x.CredentialId != null && x.PrivateKey != null && x.Deleted == null)
                .Select(x => x.CredentialId!)
                .Distinct()
                .ToListAsync(cancellationToken);
        }

        public Task<UserAccountsDAO?> GetPrivateKeyRecordAsync(string userEmail, string credentialId, CancellationToken cancellationToken = default)
        {
            string normalised = userEmail.Trim().ToLowerInvariant();

            return _context.UserAccounts
                .AsNoTracking()
                .Where(x => x.User!.ToLower() == normalised && x.CredentialId == credentialId && x.PrivateKey != null && x.Deleted == null)
                .OrderByDescending(x => x.Created)
                .ThenByDescending(x => x.Id)
                .FirstOrDefaultAsync(cancellationToken);
        }

        // One save, so the security key and its private key record are stored together or not at all.
        public Task<bool> AddCredentialAsync(UserYubiKeyCredentialDAO credential, UserAccountsDAO? privateKeyRecord, CancellationToken cancellationToken = default)
        {
            if (privateKeyRecord != null)
            {
                _context.UserAccounts.Add(privateKeyRecord);
            }

            return AddAndSaveAsync(_context.UserYubiKeyCredentials, credential, cancellationToken);
        }

        public Task<List<UserYubiKeyCredentialDAO>> GetActiveCredentialsAsync(long userId, CancellationToken cancellationToken = default)
        {
            return _context.UserYubiKeyCredentials
                .AsNoTracking()
                .Where(x => x.UserId == userId && x.Deleted == null)
                .OrderBy(x => x.Created)
                .ToListAsync(cancellationToken);
        }

        // Matching on userId too stops one user from changing another user's key.
        public Task<UserYubiKeyCredentialDAO?> GetActiveCredentialAsync(long userId, int keyId, CancellationToken cancellationToken = default)
        {
            return _context.UserYubiKeyCredentials
                .AsNoTracking()
                .FirstOrDefaultAsync(x => x.Id == keyId && x.UserId == userId && x.Deleted == null, cancellationToken);
        }

        public Task<UserYubiKeyCredentialDAO?> GetActiveCredentialAsync(long userId, byte[] credentialId, CancellationToken cancellationToken = default)
        {
            return _context.UserYubiKeyCredentials
                .AsNoTracking()
                .FirstOrDefaultAsync(x => x.CredentialId == credentialId && x.UserId == userId && x.Deleted == null, cancellationToken);
        }

        public Task<bool> UpdateCredentialAsync(UserYubiKeyCredentialDAO credential, CancellationToken cancellationToken = default)
        {
            return UpdateAndSaveAsync(_context.UserYubiKeyCredentials, credential, cancellationToken);
        }

        public async Task<bool> DeleteCredentialAsync(UserYubiKeyCredentialDAO credential, string userEmail, CancellationToken cancellationToken = default)
        {
            string normalised = userEmail.Trim().ToLowerInvariant();
            string credentialId = Base64Url.EncodeToString(credential.CredentialId);

            List<UserAccountsDAO> privateKeyRecords = await _context.UserAccounts
                .Where(x => x.User!.ToLower() == normalised && x.CredentialId == credentialId && x.Deleted == null)
                .ToListAsync(cancellationToken);

            DateTime now = DateTime.UtcNow;
            foreach (UserAccountsDAO record in privateKeyRecords)
            {
                record.Deleted = now;
                record.Updated = now;
            }

            credential.Deleted = now;
            credential.Updated = now;
            return await UpdateAndSaveAsync(_context.UserYubiKeyCredentials, credential, cancellationToken);
        }

        private async Task<bool> AddAndSaveAsync<TEntity>(DbSet<TEntity> set, TEntity entity, CancellationToken cancellationToken)
            where TEntity : class
        {
            try
            {
                await set.AddAsync(entity, cancellationToken);
                return await _context.SaveChangesAsync(cancellationToken) > 0;
            }
            catch (DbUpdateException ex)
            {
                _logger.LogError(ex, "Failed to insert {Entity}", typeof(TEntity).Name);
                return false;
            }
        }

        private async Task<bool> UpdateAndSaveAsync<TEntity>(DbSet<TEntity> set, TEntity entity, CancellationToken cancellationToken)
            where TEntity : class
        {
            try
            {
                set.Update(entity);
                return await _context.SaveChangesAsync(cancellationToken) > 0;
            }
            catch (DbUpdateException ex)
            {
                _logger.LogError(ex, "Failed to update {Entity}", typeof(TEntity).Name);
                return false;
            }
        }

        public Task<long> GetUserIdAsync(string userEmail, CancellationToken cancellationToken = default)
        {
            return _accountWebRepo.GetUserIdAsync(userEmail, cancellationToken);
        }
    }
}
