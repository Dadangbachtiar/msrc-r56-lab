// MSRC R56 Windows-runner reverse-proxy pair — YARP in front of the lab Kestrel.
// Purpose: the desync surface that CANNOT run in the Linux VM (a .NET process
// cannot TCP-connect there, so YARP-as-proxy is impossible in the VM). On the
// Windows runner both processes run normally.
//   Listens:  127.0.0.1:19080, HTTP/1.1 + HTTP/2 cleartext (h2c)
//   Forwards: http://127.0.0.1:18082 (lab Kestrel, H1+H2)
// This gives two live pair paths the VM never had:
//   (a) H1 client -> YARP -> H1 Kestrel  (YARP H1 parse/normalize behaviour)
//   (b) H2 client -> YARP -> H1 Kestrel  (H2->H1 downgrade framing)
// The Python probes (h1adv2.py / h2adv2.py) are pointed at port 19080 for the
// pair runs; the /echo endpoint on Kestrel reports what Kestrel actually
// parsed (method/proto/len/body), and each probe's desync detector (clean GET
// on the same connection afterwards) shows whether leftover bytes poisoned
// the next request.
// YARP version: 2.3.0 (NuGet Yarp.ReverseProxy). No config file — routes are
// defined in code so the whole pair is self-contained in this repo.
using System.Security.Cryptography.X509Certificates;
using Yarp.ReverseProxy.Configuration;

var builder = WebApplication.CreateBuilder(args);
var yarpCert = new X509Certificate2(Path.Combine(AppContext.BaseDirectory, "h3.pfx"), "h3lab");
builder.WebHost.ConfigureKestrel(o =>
{
    o.Listen(System.Net.IPAddress.Loopback, 19080, lo =>
        lo.Protocols = Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http1AndHttp2);
// TLS endpoint so H2 (ALPN) reaches YARP: Kestrel refuses h2c on a mixed
    // cleartext endpoint (GOAWAY HTTP_1_1_REQUIRED, proven in run #6).
    o.Listen(System.Net.IPAddress.Loopback, 19443, lo =>
             {
                 lo.Protocols = Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols.Http1AndHttp2;
                 lo.UseHttps(yarpCert);
             });
});
builder.Services.AddReverseProxy()
    .LoadFromMemory(
        routes: new[]
        {
            new RouteConfig
            {
                RouteId = "kestrel",
                ClusterId = "kestrel",
                Match = new RouteMatch { Path = "{**catch-all}" }
            }
        },
        clusters: new[]
        {
            new ClusterConfig
            {
                ClusterId = "kestrel",
                Destinations = new Dictionary<string, DestinationConfig>
                {
                    ["d1"] = new DestinationConfig { Address = "http://127.0.0.1:18082" }
                }
            }
        });

var app = builder.Build();
app.MapReverseProxy();
app.Run();
