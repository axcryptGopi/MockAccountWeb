using System.ComponentModel.DataAnnotations.Schema;

namespace axcrypt.yubikey.registration.Repository.DataModel
{
    [Table("BusinessSubscription")]
    public class BusinessSubscription : BaseDAO
    {
        [Column("bus_subs_id")]
        public string? BusinessSubscriptionId { get; set; }

        [Column("expiration")]
        public DateTime ExpirationUtc { get; set; }
    }
}
