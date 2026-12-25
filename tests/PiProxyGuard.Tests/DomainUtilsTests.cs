using PiProxyGuard.Domain.Common;
using Xunit;

namespace PiProxyGuard.Tests;

public class DomainUtilsTests
{
    [Theory]
    [InlineData("http://example.com/page.html", "example.com")]
    [InlineData("https://Sub.Example.COM:8443/x?q=1", "sub.example.com")]
    [InlineData("www.youtube.com:443", "www.youtube.com")]
    [InlineData("example.com", "example.com")]
    [InlineData("example.com.:443", "example.com")]
    [InlineData("http://example.com./x", "example.com")]
    [InlineData("93.184.216.34:443", "93.184.216.34")]
    [InlineData("[2001:DB8:0:0::1]:443", "[2001:db8::1]")]
    [InlineData("http://[2001:db8::1]:8080/x", "[2001:db8::1]")]
    [InlineData("[broken", "")]
    [InlineData("error:invalid-request", "")]
    [InlineData("", "")]
    [InlineData("   ", "")]
    public void ExtractHost_handles_common_url_shapes(string url, string expected)
    {
        Assert.Equal(expected, DomainUtils.ExtractHost(url));
    }

    [Theory]
    [InlineData("Ads.Example.com", "ads.example.com")]
    [InlineData("*.tracker.net", "tracker.net")]
    [InlineData("example.org.", "example.org")]
    public void NormalizeDomain_normalizes_valid_domains(string raw, string expected)
    {
        Assert.Equal(expected, DomainUtils.NormalizeDomain(raw));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("localhost")]
    [InlineData("noperiods")]
    [InlineData("bad domain.com")]
    [InlineData("0.0.0.0")]
    [InlineData("127.0.0.1")]
    public void NormalizeDomain_rejects_invalid_values(string? raw)
    {
        Assert.Null(DomainUtils.NormalizeDomain(raw));
    }

    [Theory]
    [InlineData("example.com", true)]
    [InlineData("a.b.example.com", true)]
    [InlineData("A.Example.COM", true)]
    [InlineData("notexample.com", false)]
    [InlineData("com", false)]
    [InlineData("", false)]
    public void Entry_covers_itself_and_its_subdomains(string domain, bool expected)
    {
        var entries = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "example.com", "other.net" };

        Assert.Equal(expected, DomainUtils.IsCoveredBy(domain, entries));
    }
}
