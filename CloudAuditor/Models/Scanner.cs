using CloudAuditor.Checks;
using CloudAuditor.Models;

namespace CloudAuditor;

public class Scanner
{
    private readonly IEnumerable<ISecurityCheck> _checks;

    public Scanner(IEnumerable<ISecurityCheck> checks) => _checks = checks;

    public ScanResult Run(Inventory inventory, string source)
    {
        var findings = new List<Finding>();
        var errors = new List<string>();

        foreach (var check in _checks)
        {
            try
            {
                findings.AddRange(check.Run(inventory));
            }
            catch (Exception ex)
            {
                errors.Add($"{check.Name}: {ex.Message}");
            }
        }

        return new ScanResult(
            DateTime.UtcNow.ToString("u"),
            source,
            findings.OrderByDescending(f => f.Severity).ToList(),
            errors);
    }
}