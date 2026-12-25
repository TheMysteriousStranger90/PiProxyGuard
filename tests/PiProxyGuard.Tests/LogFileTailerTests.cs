using System.Text;
using PiProxyGuard.Infrastructure.Parsing;
using Xunit;

namespace PiProxyGuard.Tests;

public sealed class LogFileTailerTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("ppg-tailer-").FullName;
    private readonly string _path;
    private LogPosition _position = LogPosition.Start;

    public LogFileTailerTests() => _path = Path.Combine(_directory, "access.log");

    [Fact]
    public void Reads_only_new_lines_between_polls()
    {
        Append("line-1\nline-2\n");
        Assert.Equal(["line-1", "line-2"], Poll());
        Assert.Empty(Poll());

        Append("line-3\n");
        Assert.Equal(["line-3"], Poll());
    }

    [Fact]
    public void Unfinished_line_is_read_once_it_is_complete()
    {
        Append("comp");
        Assert.Empty(Poll());

        Append("lete\npart");
        Assert.Equal(["complete"], Poll());

        Append("ial\n");
        Assert.Equal(["partial"], Poll());
    }

    [Fact]
    public void Windows_line_endings_do_not_shift_the_position()
    {
        Append("l1\r\nl2\r\nl3\r\n");
        Assert.Equal(["l1", "l2", "l3"], Poll());

        Append("l4\r\n");
        Assert.Equal(["l4"], Poll());
    }

    [Fact]
    public void Invalid_utf8_does_not_shift_the_position()
    {
        Append([.. "l1\nx"u8, 0xE9, .. "y\n"u8]);
        Assert.Equal(["l1", "x\uFFFDy"], Poll());

        Append("l3\nl4\n");
        Assert.Equal(["l3", "l4"], Poll());
    }

    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(1000)]
    public void Large_file_is_read_completely_in_bounded_batches(int maxLines)
    {
        // Lines of very different lengths, so they straddle the read buffer.
        var expected = Enumerable.Range(0, 700).Select(i => $"{i}:{new string('x', i * 7 % 997)}").ToList();
        expected.Add(new string('y', 200_000));
        Append(string.Join('\n', expected) + "\n");

        var actual = new List<string>();
        LogBatch batch;
        do
        {
            batch = LogFileTailer.ReadBatch(_path, _position, maxLines);
            Assert.InRange(batch.Lines.Count, 0, maxLines);
            actual.AddRange(batch.Lines);
            _position = batch.Position;
        }
        while (!batch.EndReached);

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void Endless_line_is_dropped_and_reading_goes_on()
    {
        Append("first\n" + new string('\0', 3 * 1024 * 1024));
        Assert.Equal(["first"], Poll());

        Append("tail of the damage\nnext\n");
        Assert.Equal("next", Poll()[^1]);
    }

    [Theory]
    [InlineData(".1")]
    [InlineData(".0")]
    public void Rest_of_the_rotated_file_is_read_before_the_new_one(string suffix)
    {
        Append("a1\na2\n");
        Poll();

        Append("a3\n");
        File.Move(_path, _path + suffix);
        Append("b1\n");

        Assert.Equal(["a3", "b1"], Poll());
        Assert.Empty(Poll());
    }

    [Fact]
    public void Lines_written_between_rename_and_reopen_are_not_lost()
    {
        Append("a1\n");
        Poll();

        File.Move(_path, _path + ".1");
        Assert.Empty(Poll());

        File.AppendAllText(_path + ".1", "a2\n");
        Append(string.Empty); // logrotate creates the new file empty
        Assert.Equal(["a2"], Poll());

        File.AppendAllText(_path + ".1", "a3\n");
        Append("b1\n");
        Assert.Equal(["a3", "b1"], Poll());
    }

    [Fact]
    public void Copied_and_truncated_log_is_followed()
    {
        Append("a1\n");
        Poll();

        Append("a2\n");
        File.Copy(_path, _path + ".1");
        File.WriteAllText(_path, "b1\n");

        Assert.Equal(["a2", "b1"], Poll());
    }

    [Fact]
    public void Missing_previous_file_is_reported_and_the_new_one_is_read()
    {
        Append("a1\n");
        Poll();
        File.WriteAllText(_path + ".1", "from another day\n");
        File.WriteAllText(_path, "b1\n");

        var batch = LogFileTailer.ReadBatch(_path, _position, 100);

        Assert.True(batch.PreviousFileMissing);
        Assert.Equal(["b1"], batch.Lines);
    }

    [Fact]
    public void Missing_file_keeps_the_position()
    {
        var position = new LogPosition(100, "x");

        var batch = LogFileTailer.ReadBatch(_path, position, 100);

        Assert.Empty(batch.Lines);
        Assert.True(batch.EndReached);
        Assert.Equal(position, batch.Position);
    }

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private void Append(string text) => Append(Encoding.UTF8.GetBytes(text));

    private void Append(byte[] bytes)
    {
        using var stream = new FileStream(_path, FileMode.Append);
        stream.Write(bytes);
    }

    /// <summary>Everything one poll of the worker would read.</summary>
    private List<string> Poll()
    {
        var lines = new List<string>();
        LogBatch batch;
        do
        {
            batch = LogFileTailer.ReadBatch(_path, _position, maxLines: 100);
            lines.AddRange(batch.Lines);
            _position = batch.Position;
        }
        while (!batch.EndReached);

        return lines;
    }
}
