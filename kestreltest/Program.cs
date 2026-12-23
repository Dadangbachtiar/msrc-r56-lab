// MSRC R56 Windows-runner lab server — ported from lab/live/kestreltest/Program.cs.
// Differences vs the Linux lab copy: the H3 cert path is resolved relative to the
// app base directory (h3.pfx is copied next to the dll by the workflow), so the
// same source runs on Windows (GitHub Actions windows-latest) and Linux.
// Endpoints: 18082 H1+H2, 18083 h2c-only, 18084 H3/QUIC (self-signed h3.pfx, pw h3lab).
//   GET  /     -> "kestrel-ok"
//   GET  /echo -> method/proto/len/body echo
//   POST /echo -> same, with body
// .NET 8. HTTP/3 via UseQuic (MsQuic ships with the ASP.NET Core shared framework
// on Windows; no extra native lib needed, unlike the Linux lab which needed
// libmsquic.so.2.3.0).
using System.Net;
using System.Security.Cryptography.X509Certificates;
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseQuic();
var certPath = Path.Combine(AppContext.BaseDirectory, "h3.pfx");
builder.WebHost.ConfigureKestrel(o => {
    o.Listen(IPAddress.Loopback, 18082, lo => lo.Protocols = Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http1AndHttp2);
    o.Listen(IPAddress.Loopback, 18083, lo => lo.Protocols = Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http2);
    var h3cert = new X509Certificate2(certPath, "h3lab");
    o.Listen(IPAddress.Loopback, 18084, lo => { lo.Protocols = Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http3; lo.UseHttps(h3cert); });
});
var app = builder.Build();
app.MapGet("/", () => "kestrel-ok");
app.MapGet("/echo", (HttpRequest r) => $"method={r.Method} proto={r.Protocol} len={r.ContentLength} cl={r.Headers.ContentLength}");
app.MapPost("/echo", async (HttpRequest r) => {
    using var sr = new StreamReader(r.Body);
    var b = await sr.ReadToEndAsync();
    return $"method={r.Method} proto={r.Protocol} len={r.ContentLength} body=[{b}]";
});
app.Run();
