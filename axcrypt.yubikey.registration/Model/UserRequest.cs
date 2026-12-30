using System.ComponentModel.DataAnnotations;

namespace axcrypt.yubikey.registration.Model;

public class UserRequest
{
    [Required, EmailAddress]
    public string UserEmail { get; set; } = string.Empty;
}
