using CloudAuditor.Checks;
using CloudAuditor.Models;

public class CheckTests
{
    static Inventory Inv(List<StorageAccount>? s = null, List<NsgRule>? n = null, List<RoleAssignment>? r = null)
        => new("", s ?? new(), n ?? new(), r ?? new(), new());

    [Fact]
    public void PublicStorage_IsFlagged() =>
        Assert.Single(new PublicStorageCheck().Run(Inv(s: new() { new("a", true, true) })));

    [Fact]
    public void PrivateStorage_IsNotFlagged() =>
        Assert.Empty(new PublicStorageCheck().Run(Inv(s: new() { new("a", false, true) })));

    [Fact]
    public void OpenSsh_IsFlagged() =>
        Assert.Single(new OpenNsgRuleCheck().Run(Inv(n: new() { new("nsg", "r", "22", "0.0.0.0/0", "Allow", "Inbound") })));

    [Fact]
    public void OpenHttps_IsNotFlagged() =>
        Assert.Empty(new OpenNsgRuleCheck().Run(Inv(n: new() { new("nsg", "r", "443", "0.0.0.0/0", "Allow", "Inbound") })));

    [Theory]
    [InlineData(3, 0)]
    [InlineData(4, 1)]
    public void Owners_FlaggedOnlyAboveThree(int owners, int expected)
    {
        var roles = Enumerable.Range(0, owners)
            .Select(i => new RoleAssignment($"u{i}", "Owner", "subscription")).ToList();
        Assert.Equal(expected, new IamCheck().Run(Inv(r: roles)).Count);
    }
}