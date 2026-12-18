namespace CloudAuditor.Models;

public record ScanResult(
    string ScannedAt,
    string Source,
    List<Finding> Findings,
    List<string> Errors
);