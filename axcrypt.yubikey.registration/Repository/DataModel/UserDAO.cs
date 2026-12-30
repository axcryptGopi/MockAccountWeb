using System.ComponentModel.DataAnnotations.Schema;

namespace axcrypt.yubikey.registration.Repository.DataModel
{
    [Table("User")]
    public class UserDAO : BaseDAO
    {
        [Column("useremail")]
        public string UserEmail { get; set; } = string.Empty;
    }
}