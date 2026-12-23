using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace CloudilyaClientFileSource.Controllers;

// Creates the DVS script folders on THIS machine (the college's local media server).
//
// Why it lives here and not in the cloud API: this server only accepts connections from the
// college's IP, so our cloud servers cannot reach it. The ERP page (opened by the COE user on
// campus) calls this endpoint straight from the browser, using the user's ERP login JWT.
//
// POST /api/ScriptFolder/create
// Authorization: Bearer <ERP JWT>
// { "folderPaths": [ "D:\\Scripts\\R22\\Exam1\\CS101", ... ] }
[ApiController]
[Route("api/ScriptFolder")]
[Authorize]
public class ScriptFolderController : ControllerBase
{
    private readonly IConfiguration _configuration;
    private readonly ILogger<ScriptFolderController> _logger;

    public ScriptFolderController(IConfiguration configuration, ILogger<ScriptFolderController> logger)
    {
        _configuration = configuration;
        _logger = logger;
    }

    public class CreateFoldersRequest
    {
        public List<string>? FolderPaths { get; set; }
    }

    public class FolderResult
    {
        public string Path { get; set; } = "";
        // Created | Exists | Rejected | Failed
        public string Status { get; set; } = "";
        public string? Message { get; set; }
    }

    [HttpPost("create")]
    public IActionResult Create([FromBody] CreateFoldersRequest request)
    {
        var paths = (request?.FolderPaths ?? new List<string>())
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (paths.Count == 0)
            return BadRequest(new { success = false, message = "No folder paths were sent." });

        int maxFolders = _configuration.GetValue<int?>("ScriptFolder:MaxFoldersPerRequest") ?? 1000;
        if (paths.Count > maxFolders)
            return BadRequest(new { success = false, message = $"Too many folders in one request (max {maxFolders})." });

        // Optional tenant check: if this machine is configured for one group, refuse tokens
        // issued for any other group.
        string? expectedGrp = _configuration["ScriptFolder:GrpCode"];
        if (!string.IsNullOrWhiteSpace(expectedGrp))
        {
            string? tokenGrp = User.FindFirst("GrpCode")?.Value;
            if (!string.Equals(tokenGrp, expectedGrp, StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogWarning("Script folder request refused: token group '{TokenGrp}' is not '{ExpectedGrp}'.", tokenGrp, expectedGrp);
                return StatusCode(403, new { success = false, message = "This media server does not belong to your institution." });
            }
        }

        var allowedRoots = (_configuration.GetSection("ScriptFolder:AllowedRoots").Get<string[]>() ?? Array.Empty<string>())
            .Where(r => !string.IsNullOrWhiteSpace(r))
            .Select(NormalizeRoot)
            .ToList();

        if (allowedRoots.Count == 0)
            _logger.LogWarning("ScriptFolder:AllowedRoots is not configured - folders can be created anywhere on this machine.");

        var results = new List<FolderResult>();

        foreach (var rawPath in paths)
        {
            var result = new FolderResult { Path = rawPath };

            try
            {
                string? error = ValidatePath(rawPath, allowedRoots, out string fullPath);
                if (error != null)
                {
                    result.Status = "Rejected";
                    result.Message = error;
                }
                else if (Directory.Exists(fullPath))
                {
                    result.Status = "Exists";
                }
                else
                {
                    Directory.CreateDirectory(fullPath);
                    result.Status = "Created";
                }
            }
            catch (UnauthorizedAccessException)
            {
                result.Status = "Failed";
                result.Message = "Access denied. The service account cannot create this folder.";
            }
            catch (Exception ex) when (ex is IOException || ex is NotSupportedException || ex is ArgumentException)
            {
                // e.g. the drive does not exist on this machine.
                result.Status = "Failed";
                result.Message = ex.Message;
            }

            results.Add(result);
        }

        string userId = User.FindFirst("Userid")?.Value ?? "";
        _logger.LogInformation("Script folders by user {UserId} from {Ip}: {Created} created, {Exists} existing, {Bad} failed/rejected.",
            userId, HttpContext.Connection.RemoteIpAddress,
            results.Count(r => r.Status == "Created"),
            results.Count(r => r.Status == "Exists"),
            results.Count(r => r.Status == "Rejected" || r.Status == "Failed"));

        bool allOk = results.All(r => r.Status == "Created" || r.Status == "Exists");

        return Ok(new
        {
            success = allOk,
            created = results.Count(r => r.Status == "Created"),
            existing = results.Count(r => r.Status == "Exists"),
            failed = results.Count(r => r.Status == "Rejected" || r.Status == "Failed"),
            results
        });
    }

    // Returns an error message, or null when the path is allowed.
    private static string? ValidatePath(string rawPath, List<string> allowedRoots, out string fullPath)
    {
        fullPath = "";

        if (rawPath.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
            return "Path contains invalid characters.";

        if (!Path.IsPathFullyQualified(rawPath))
            return "Path must be a full path (for example D:\\Scripts\\...).";

        // Refuse "..", so a path cannot climb out of the allowed root.
        var segments = rawPath.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
        if (segments.Any(s => s == ".."))
            return "Path must not contain '..'.";

        fullPath = Path.GetFullPath(rawPath);

        if (allowedRoots.Count > 0)
        {
            string candidate = NormalizeRoot(fullPath);
            if (!allowedRoots.Any(root => candidate.StartsWith(root, StringComparison.OrdinalIgnoreCase)))
                return "Path is outside the folders this media server allows.";
        }

        return null;
    }

    // Full path with one trailing separator, so "D:\Scripts" does not also allow "D:\Scripts2".
    private static string NormalizeRoot(string path)
    {
        string full = Path.GetFullPath(path.Trim());
        return full.EndsWith(Path.DirectorySeparatorChar) ? full : full + Path.DirectorySeparatorChar;
    }
}
