using System.ComponentModel.DataAnnotations.Schema;

namespace axcrypt.yubikey.registration.Repository.DataModel
{
    [Table("PrivateSubscription")]
    public class PrivateSubscription : BaseDAO
    {
        [Column("email")]
        public string Email { get; set; } = string.Empty;

        [Column("subscription_level")]
        public string? Level { get; set; }

        [Column("expirationtime")]
        public DateTime ExpirationTimeUtc { get; set; }
    }
}
