using System;

namespace PostQuantum.MLKem.Internal;

/// <summary>Argument validation shared by the public API.</summary>
internal static class Guard
{
    public static void Length(ReadOnlySpan<byte> buffer, int expected, string paramName)
    {
        if (buffer.Length != expected)
        {
            throw new ArgumentException($"Expected {expected} bytes but got {buffer.Length}.", paramName);
        }
    }

    /// <summary>Rejects overlapping buffers: aliasing an output with an input or another output is almost always a bug.</summary>
    public static void NoOverlap(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, string paramName)
    {
        if (a.Overlaps(b))
        {
            throw new ArgumentException("Buffers must not overlap.", paramName);
        }
    }
}
