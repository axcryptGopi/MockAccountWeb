using System.ComponentModel.DataAnnotations.Schema;

namespace axcrypt.yubikey.registration.Repository.DataModel
{
    public class BaseDAO : BaseTimestampDAO
    {
        [Column("id")]
        public long Id { get; set; }
    }
}