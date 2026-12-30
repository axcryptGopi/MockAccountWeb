using axcrypt.yubikey.registration.Repository.Providers;
using axcrypt.yubikey.registration.Repository.Providers.Interface;
using axcrypt.yubikey.registration.Services.Implementations;
using axcrypt.yubikey.registration.Services.Interfaces;
using axcrypt.yubikey.registration.Utility;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.

builder.Services.AddControllers();
// Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
builder.Services.AddOpenApi();

builder.Services.AddAppDatabase(builder.Configuration);

builder.Services.AddMemoryCache();

builder.Services.AddAppFido2(builder.Configuration);

builder.Configuration.AddJsonFile("approved-security-keys.json", optional: false, reloadOnChange: true);
builder.Services.Configure<ApprovedSecurityKeySettings>(builder.Configuration.GetSection(ApprovedSecurityKeySettings.SectionName));
builder.Services.AddSingleton<IApprovedSecurityKeys, ApprovedSecurityKeys>();

builder.Services.Configure<TestAccountSiteSettings>(builder.Configuration.GetSection(TestAccountSiteSettings.SectionName));
builder.Services.AddHttpClient<IAccountSiteClient, TestAccountSiteClient>(client => client.Timeout = Timeout.InfiniteTimeSpan)
    .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });

// ---- App services ----
builder.Services.AddScoped<IYubiKeyProvider, YubiKeyProvider>();
builder.Services.AddScoped<IYubiKeyService, YubiKeyService>();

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