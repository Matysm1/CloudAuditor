using System.Text.Json;
using System.Text.Json.Serialization;
using CloudAuditor.Models;

namespace CloudAuditor.Reports;

public static class JsonReportWriter
{
    public static void Write(ScanResult result, string path)
    {
        var options = new JsonSerializerOptions { WriteIndented = true };
        options.Converters.Add(new JsonStringEnumConverter());
        File.WriteAllText(path, JsonSerializer.Serialize(result, options));
    }
}