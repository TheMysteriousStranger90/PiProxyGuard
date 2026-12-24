using System.Text;

namespace PiProxyGuard.Infrastructure.Parsing;

/// <summary>
/// Where reading stopped: a byte offset plus the first line of the file it belongs to,
/// which tells the file apart from its successor after a log rotation. A null
/// fingerprint means that nothing has been read yet.
/// </summary>
public sealed record LogPosition(long Offset, string? Fingerprint)
{
    /// <summary>The very beginning, before any file was seen.</summary>
    public static readonly LogPosition Start = new(0, null);
}

/// <summary>
/// Complete lines read in one step and the position after them.
/// <paramref name="EndReached"/> is false when more lines can be read right away.
/// <paramref name="PreviousFileMissing"/> is true when the log was rotated and the old
/// file is gone, so its last lines may be lost.
/// </summary>
public sealed record LogBatch(
    IReadOnlyList<string> Lines, LogPosition Position, bool EndReached, bool PreviousFileMissing);

/// <summary>
/// Reads new lines of a log file in bounded batches, counting raw bytes so the position
/// stays exact whatever the line endings or encoding errors. After a rotation the rest
/// of the previous file is read before the new one. An unfinished last line is left for
/// the next call.
/// </summary>
public static class LogFileTailer
{
    // Squid caps URLs far below this; a longer "line" is file corruption, not a request.
    private const int MaxLineBytes = 1024 * 1024;

    private const int InitialBufferBytes = 64 * 1024;

    // logrotate renames to ".1", Squid's own "logfile_rotate" to ".0".
    private static readonly string[] RotatedSuffixes = [".1", ".0"];

    public static LogBatch ReadBatch(string filePath, LogPosition position, int maxLines)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxLines, 1);

        using var current = TryOpen(filePath);
        var currentFingerprint = current is null ? null : ReadFirstLine(current);

        if (position.Fingerprint is null || position.Fingerprint == currentFingerprint)
        {
            // Not rotated. A file shorter than the offset was truncated: start over.
            return current is null || currentFingerprint is null
                ? new LogBatch([], position, EndReached: true, PreviousFileMissing: false)
                : ReadFrom(current, position.Offset <= current.Length ? position.Offset : 0, currentFingerprint, maxLines);
        }

        using var previous = TryOpenRotated(filePath, position);
        if (previous is not null)
        {
            var rest = ReadFrom(previous, position.Offset, position.Fingerprint, maxLines);
            if (rest.Lines.Count > 0)
            {
                // Come back for the new file, which may already hold lines.
                return rest with { EndReached = false };
            }
        }

        // Until the new file has a complete line, keep pointing at the old one: Squid may
        // still be writing to it between the rename and the reopen.
        return current is null || currentFingerprint is null
            ? new LogBatch([], position, EndReached: true, PreviousFileMissing: false)
            : ReadFrom(current, 0, currentFingerprint, maxLines) with { PreviousFileMissing = previous is null };
    }

    private static LogBatch ReadFrom(FileStream stream, long offset, string fingerprint, int maxLines)
    {
        stream.Seek(offset, SeekOrigin.Begin);

        var lines = new List<string>();
        var buffer = new byte[InitialBufferBytes];
        var held = 0; // bytes in the buffer; the first one sits at file position "offset"

        while (true)
        {
            var read = stream.Read(buffer, held, buffer.Length - held);
            if (read == 0)
            {
                return new LogBatch(lines, new LogPosition(offset, fingerprint), EndReached: true, false);
            }

            held += read;
            var start = 0;
            while (lines.Count < maxLines)
            {
                var length = buffer.AsSpan(start, held - start).IndexOf((byte)'\n');
                if (length < 0)
                {
                    break;
                }

                lines.Add(Decode(buffer.AsSpan(start, length)));
                start += length + 1;
            }

            offset += start;
            if (lines.Count == maxLines)
            {
                return new LogBatch(lines, new LogPosition(offset, fingerprint), EndReached: false, false);
            }

            // Move the unfinished line to the front and make room for the rest of it.
            buffer.AsSpan(start, held - start).CopyTo(buffer);
            held -= start;
            if (held == buffer.Length)
            {
                if (buffer.Length < MaxLineBytes)
                {
                    Array.Resize(ref buffer, buffer.Length * 2);
                }
                else
                {
                    offset += held;
                    held = 0;
                }
            }
        }
    }

    /// <summary>The first line, or null while it is not complete yet.</summary>
    private static string? ReadFirstLine(FileStream stream)
    {
        var buffer = new byte[4096];
        var held = 0;
        while (true)
        {
            var read = stream.Read(buffer, held, buffer.Length - held);
            if (read == 0)
            {
                return null;
            }

            var length = buffer.AsSpan(held, read).IndexOf((byte)'\n');
            held += read;
            if (length >= 0)
            {
                return Decode(buffer.AsSpan(0, held - read + length));
            }

            if (held == buffer.Length)
            {
                if (buffer.Length >= MaxLineBytes)
                {
                    return Decode(buffer);
                }

                Array.Resize(ref buffer, buffer.Length * 2);
            }
        }
    }

    private static FileStream? TryOpenRotated(string filePath, LogPosition position)
    {
        foreach (var suffix in RotatedSuffixes)
        {
            var stream = TryOpen(filePath + suffix);
            if (stream is null)
            {
                continue;
            }

            if (stream.Length >= position.Offset && ReadFirstLine(stream) == position.Fingerprint)
            {
                return stream;
            }

            stream.Dispose();
        }

        return null;
    }

    private static FileStream? TryOpen(string path)
    {
        try
        {
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }

    // Invalid bytes become U+FFFD; the position is counted in raw bytes, so that is harmless.
    private static string Decode(ReadOnlySpan<byte> line) =>
        Encoding.UTF8.GetString(line.EndsWith("\r"u8) ? line[..^1] : line);
}
