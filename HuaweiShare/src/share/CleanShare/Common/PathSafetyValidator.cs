namespace CleanShare.Common;

/// <summary>
/// Validates relative file names received over network protocols to prevent directory traversal
/// and illegal path injection attacks.
/// </summary>
public static class PathSafetyValidator
{
    /// <summary>
    /// Validates that <paramref name="relativePath"/> is a non-empty, safe relative file path
    /// containing no rooted segments, drive specifiers, control characters, or <c>..</c> segments.
    /// </summary>
    /// <returns>Normalized relative path using forward slashes.</returns>
    /// <exception cref="InvalidDataException">Thrown when the path violates safety rules.</exception>
    public static string ValidateSafeRelativePath(string relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath))
        {
            throw new InvalidDataException("File name must not be null, empty, or whitespace.");
        }

        foreach (char ch in relativePath)
        {
            if (ch < 0x20 || ch == ':' || ch == '*' || ch == '?' || ch == '"' || ch == '<' || ch == '>' || ch == '|')
            {
                throw new InvalidDataException($"File name contains prohibited character (U+{(int)ch:X4}).");
            }
        }

        if (relativePath[0] is '/' or '\\' || Path.IsPathRooted(relativePath))
        {
            throw new InvalidDataException($"Absolute or rooted file paths are prohibited: '{relativePath}'.");
        }

        string[] segments = relativePath.Split(['/', '\\']);
        if (segments.Length == 0)
        {
            throw new InvalidDataException("File name contains no valid segments.");
        }

        foreach (string segment in segments)
        {
            if (string.IsNullOrWhiteSpace(segment))
            {
                throw new InvalidDataException($"File path contains an empty segment: '{relativePath}'.");
            }

            if (segment is "." or "..")
            {
                throw new InvalidDataException($"Path traversal segment '{segment}' is prohibited in '{relativePath}'.");
            }

            // Guard trailing dots/spaces on Windows path components.
            if (segment.EndsWith('.') || segment.EndsWith(' '))
            {
                throw new InvalidDataException($"Path segment cannot end with dot or space: '{segment}'.");
            }
        }

        return string.Join('/', segments);
    }

    /// <summary>
    /// Resolves a validated relative file path inside <paramref name="destinationRoot"/> and verifies
    /// that the canonical full path stays strictly underneath the destination root directory.
    /// </summary>
    public static string ResolveSafeDestinationPath(string destinationRoot, string relativePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationRoot);
        string normalizedRelative = ValidateSafeRelativePath(relativePath);

        string fullRoot = Path.GetFullPath(destinationRoot);
        if (!fullRoot.EndsWith(Path.DirectorySeparatorChar))
        {
            fullRoot += Path.DirectorySeparatorChar;
        }

        string osRelative = normalizedRelative.Replace('/', Path.DirectorySeparatorChar);
        string combined = Path.GetFullPath(Path.Combine(fullRoot, osRelative));

        if (!combined.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException($"Resolved destination path escaped target directory: '{relativePath}'.");
        }

        return combined;
    }
}
