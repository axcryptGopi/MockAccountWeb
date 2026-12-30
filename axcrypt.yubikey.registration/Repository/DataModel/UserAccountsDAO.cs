using System.ComponentModel.DataAnnotations.Schema;

namespace axcrypt.yubikey.registration.Repository.DataModel
{
    // The account key table, owned by the AxCrypt DB API. Must stay in step with UserAccountsDAO there.
    [Table("UserAccounts")]
    public class UserAccountsDAO
    {
        [Column("id")]
        public int Id { get; set; }

        [Column("user")]
        public string? User { get; set; }

        [Column("userid")]
        public int UserId { get; set; }

        [Column("subscriptionlevel")]
        public string? SubscriptionLevel { get; set; }

        [Column("status")]
        public string? AccountStatus { get; set; }

        [Column("signature")]
        public string? Signature { get; set; }

        [Column("thumbprint")]
        public string Thumbprint { get; set; } = string.Empty;

        [Column("keypairstatus")]
        public int KeypairStatus { get; set; }

        [Column("publickey")]
        public string PublicKey { get; set; } = string.Empty;

        [Column("privatekey")]
        public byte[]? PrivateKey { get; set; }

        // Null: private key encrypted with the passphrase. Set: encrypted with this security key's PRF output.
        [Column("credentialid")]
        public string? CredentialId { get; set; }

        [Column("created")]
        public DateTime Created { get; set; }

        [Column("updated")]
        public DateTime Updated { get; set; }

        [Column("deleted")]
        public DateTime? Deleted { get; set; }
    }
}
