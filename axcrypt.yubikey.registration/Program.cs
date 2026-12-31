using AxCrypt.Authenticator.Fido2;
using axcrypt.yubikey.registration.Repository.Providers;
using axcrypt.yubikey.registration.Utility;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.

builder.Services.AddControllers();
// Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
builder.Services.AddOpenApi();

builder.Services.AddAppDatabase(builder.Configuration);

builder.Services.AddMemoryCache();

builder.Services.AddAppFido2(builder.Configuration);

// ---- Fido2AuthService library ----
builder.Services.AddScoped<IAccountWeb, AccountWebProvider>();
builder.Services.AddSingleton<ApprovedAuthenticators>();
builder.Services.AddScoped<Fido2AuthRepo>();
builder.Services.AddScoped<Fido2AuthService>();

var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    app.UseSwaggerUI(options => options.SwaggerEndpoint("/openapi/v1.json", "v1"));
}

app.UseHttpsRedirection();
app.UseAuthorization();

app.MapControllers();
app.MapAppleAppSiteAssociation(app.Configuration);

app.Run();