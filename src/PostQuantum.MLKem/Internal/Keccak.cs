using System;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace PostQuantum.MLKem.Internal;

/// <summary>The 1600-bit Keccak state as 25 inline 64-bit lanes (lives on the stack inside <see cref="KeccakSponge"/>).</summary>
[InlineArray(25)]
internal struct KeccakState
{
    private ulong _lane0;
}

/// <summary>
/// Allocation-free Keccak sponge (FIPS 202) for SHA3-256, SHA3-512, SHAKE128 and SHAKE256 with incremental squeezing.
/// </summary>
/// <remarks>
/// <para>
/// A <c>ref struct</c>: the whole state lives on the stack, so the GC can never relocate (and thereby duplicate)
/// secret-dependent state, and <see cref="Clear"/> reliably destroys it (FIPS 203 §3.3).
/// </para>
/// <para>
/// The permutation is fully unrolled with lanes in locals (generated from the FIPS 202 ρ/π tables), which removes the
/// array indexing, modulo arithmetic and bounds checks of a textbook loop. Byte order is handled explicitly, so the
/// code is correct on big-endian hosts too.
/// </para>
/// </remarks>
internal ref struct KeccakSponge
{
    public const int Shake128Rate = 168;
    public const int Shake256Rate = 136;
    private const int Sha3_256Rate = 136;
    private const int Sha3_512Rate = 72;
    private const byte Sha3Domain = 0x06;
    private const byte ShakeDomain = 0x1F;

    private static ReadOnlySpan<ulong> RoundConstants =>
    [
        0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808AUL, 0x8000000080008000UL,
        0x000000000000808BUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
        0x000000000000008AUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000AUL,
        0x000000008000808BUL, 0x800000000000008BUL, 0x8000000000008089UL, 0x8000000000008003UL,
        0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800AUL, 0x800000008000000AUL,
        0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL,
    ];

    private KeccakState _state;
    private readonly int _rate;
    private readonly byte _domain;
    private int _offset;
    private bool _squeezing;

    private KeccakSponge(int rate, byte domain)
    {
        _rate = rate;
        _domain = domain;
        _offset = 0;
        _squeezing = false;
    }

    /// <summary>Creates a SHAKE128 sponge.</summary>
    public static KeccakSponge Shake128() => new(Shake128Rate, ShakeDomain);

    /// <summary>Creates a SHAKE256 sponge.</summary>
    public static KeccakSponge Shake256() => new(Shake256Rate, ShakeDomain);

    /// <summary>H: SHA3-256(input) → 32 bytes.</summary>
    public static void Sha3_256(ReadOnlySpan<byte> input, Span<byte> destination)
    {
        var sponge = new KeccakSponge(Sha3_256Rate, Sha3Domain);
        sponge.Absorb(input);
        sponge.Squeeze(destination[..32]);
        sponge.Clear();
    }

    /// <summary>G: SHA3-512(a ‖ b) → 64 bytes, without materializing the concatenation.</summary>
    public static void Sha3_512(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, Span<byte> destination)
    {
        var sponge = new KeccakSponge(Sha3_512Rate, Sha3Domain);
        sponge.Absorb(a);
        sponge.Absorb(b);
        sponge.Squeeze(destination[..64]);
        sponge.Clear();
    }

    /// <summary>SHAKE256(a ‖ b) truncated to <c>destination.Length</c> bytes (used for J and PRF).</summary>
    public static void Shake256(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, Span<byte> destination)
    {
        var sponge = new KeccakSponge(Shake256Rate, ShakeDomain);
        sponge.Absorb(a);
        sponge.Absorb(b);
        sponge.Squeeze(destination);
        sponge.Clear();
    }

    /// <summary>Absorbs <paramref name="data"/>; must not be called after squeezing started.</summary>
    public void Absorb(scoped ReadOnlySpan<byte> data)
    {
        if (_squeezing)
        {
            ThrowAbsorbAfterSqueeze();
        }

        while (!data.IsEmpty)
        {
            if (_offset == 0 && data.Length >= _rate)
            {
                for (int i = 0; i < _rate / 8; i++)
                {
                    _state[i] ^= BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(i * 8, 8));
                }

                Permute(ref _state);
                data = data[_rate..];
                continue;
            }

            int take = Math.Min(_rate - _offset, data.Length);
            for (int i = 0; i < take; i++)
            {
                XorByte(_offset + i, data[i]);
            }

            _offset += take;
            data = data[take..];
            if (_offset == _rate)
            {
                Permute(ref _state);
                _offset = 0;
            }
        }
    }

    /// <summary>Squeezes <c>output.Length</c> bytes; can be called repeatedly (XOF semantics).</summary>
    public void Squeeze(scoped Span<byte> output)
    {
        if (!_squeezing)
        {
            XorByte(_offset, _domain);
            XorByte(_rate - 1, 0x80);
            Permute(ref _state);
            _offset = 0;
            _squeezing = true;
        }

        while (!output.IsEmpty)
        {
            if (_offset == _rate)
            {
                Permute(ref _state);
                _offset = 0;
            }

            if (_offset == 0 && output.Length >= _rate)
            {
                for (int i = 0; i < _rate / 8; i++)
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(output.Slice(i * 8, 8), _state[i]);
                }

                output = output[_rate..];
                _offset = _rate;
                continue;
            }

            int take = Math.Min(_rate - _offset, output.Length);
            for (int i = 0; i < take; i++)
            {
                int index = _offset + i;
                output[i] = (byte)(_state[index >> 3] >> ((index & 7) * 8));
            }

            _offset += take;
            output = output[take..];
        }
    }

    /// <summary>Destroys the sponge state.</summary>
    public void Clear()
    {
        Span<ulong> lanes = _state;
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(lanes)); // never elided, unlike Span.Clear
        _offset = 0;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void XorByte(int index, byte value) => _state[index >> 3] ^= (ulong)value << ((index & 7) * 8);

    private static void ThrowAbsorbAfterSqueeze() =>
        throw new InvalidOperationException("Cannot absorb after squeezing has started.");

    /// <summary>Keccak-f[1600], 24 rounds. Round body generated from the FIPS 202 tables (see tools/keccak_gen.py).</summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static void Permute(ref KeccakState state)
    {
        ulong a0 = state[0];
        ulong a1 = state[1];
        ulong a2 = state[2];
        ulong a3 = state[3];
        ulong a4 = state[4];
        ulong a5 = state[5];
        ulong a6 = state[6];
        ulong a7 = state[7];
        ulong a8 = state[8];
        ulong a9 = state[9];
        ulong a10 = state[10];
        ulong a11 = state[11];
        ulong a12 = state[12];
        ulong a13 = state[13];
        ulong a14 = state[14];
        ulong a15 = state[15];
        ulong a16 = state[16];
        ulong a17 = state[17];
        ulong a18 = state[18];
        ulong a19 = state[19];
        ulong a20 = state[20];
        ulong a21 = state[21];
        ulong a22 = state[22];
        ulong a23 = state[23];
        ulong a24 = state[24];

        for (int round = 0; round < 24; round++)
        {
            // θ
            ulong c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
            ulong c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
            ulong c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
            ulong c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
            ulong c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;
            ulong d0 = c4 ^ BitOperations.RotateLeft(c1, 1);
            ulong d1 = c0 ^ BitOperations.RotateLeft(c2, 1);
            ulong d2 = c1 ^ BitOperations.RotateLeft(c3, 1);
            ulong d3 = c2 ^ BitOperations.RotateLeft(c4, 1);
            ulong d4 = c3 ^ BitOperations.RotateLeft(c0, 1);
            a0 ^= d0; a1 ^= d1; a2 ^= d2; a3 ^= d3; a4 ^= d4;
            a5 ^= d0; a6 ^= d1; a7 ^= d2; a8 ^= d3; a9 ^= d4;
            a10 ^= d0; a11 ^= d1; a12 ^= d2; a13 ^= d3; a14 ^= d4;
            a15 ^= d0; a16 ^= d1; a17 ^= d2; a18 ^= d3; a19 ^= d4;
            a20 ^= d0; a21 ^= d1; a22 ^= d2; a23 ^= d3; a24 ^= d4;
            // ρ and π: B[y, 2x+3y] = ROT(A[x,y], r[x,y])
            ulong b0 = a0;
            ulong b1 = BitOperations.RotateLeft(a6, 44);
            ulong b2 = BitOperations.RotateLeft(a12, 43);
            ulong b3 = BitOperations.RotateLeft(a18, 21);
            ulong b4 = BitOperations.RotateLeft(a24, 14);
            ulong b5 = BitOperations.RotateLeft(a3, 28);
            ulong b6 = BitOperations.RotateLeft(a9, 20);
            ulong b7 = BitOperations.RotateLeft(a10, 3);
            ulong b8 = BitOperations.RotateLeft(a16, 45);
            ulong b9 = BitOperations.RotateLeft(a22, 61);
            ulong b10 = BitOperations.RotateLeft(a1, 1);
            ulong b11 = BitOperations.RotateLeft(a7, 6);
            ulong b12 = BitOperations.RotateLeft(a13, 25);
            ulong b13 = BitOperations.RotateLeft(a19, 8);
            ulong b14 = BitOperations.RotateLeft(a20, 18);
            ulong b15 = BitOperations.RotateLeft(a4, 27);
            ulong b16 = BitOperations.RotateLeft(a5, 36);
            ulong b17 = BitOperations.RotateLeft(a11, 10);
            ulong b18 = BitOperations.RotateLeft(a17, 15);
            ulong b19 = BitOperations.RotateLeft(a23, 56);
            ulong b20 = BitOperations.RotateLeft(a2, 62);
            ulong b21 = BitOperations.RotateLeft(a8, 55);
            ulong b22 = BitOperations.RotateLeft(a14, 39);
            ulong b23 = BitOperations.RotateLeft(a15, 41);
            ulong b24 = BitOperations.RotateLeft(a21, 2);
            // χ
            a0 = b0 ^ (~b1 & b2);
            a1 = b1 ^ (~b2 & b3);
            a2 = b2 ^ (~b3 & b4);
            a3 = b3 ^ (~b4 & b0);
            a4 = b4 ^ (~b0 & b1);
            a5 = b5 ^ (~b6 & b7);
            a6 = b6 ^ (~b7 & b8);
            a7 = b7 ^ (~b8 & b9);
            a8 = b8 ^ (~b9 & b5);
            a9 = b9 ^ (~b5 & b6);
            a10 = b10 ^ (~b11 & b12);
            a11 = b11 ^ (~b12 & b13);
            a12 = b12 ^ (~b13 & b14);
            a13 = b13 ^ (~b14 & b10);
            a14 = b14 ^ (~b10 & b11);
            a15 = b15 ^ (~b16 & b17);
            a16 = b16 ^ (~b17 & b18);
            a17 = b17 ^ (~b18 & b19);
            a18 = b18 ^ (~b19 & b15);
            a19 = b19 ^ (~b15 & b16);
            a20 = b20 ^ (~b21 & b22);
            a21 = b21 ^ (~b22 & b23);
            a22 = b22 ^ (~b23 & b24);
            a23 = b23 ^ (~b24 & b20);
            a24 = b24 ^ (~b20 & b21);
            // ι
            a0 ^= RoundConstants[round];
        }

        state[0] = a0;
        state[1] = a1;
        state[2] = a2;
        state[3] = a3;
        state[4] = a4;
        state[5] = a5;
        state[6] = a6;
        state[7] = a7;
        state[8] = a8;
        state[9] = a9;
        state[10] = a10;
        state[11] = a11;
        state[12] = a12;
        state[13] = a13;
        state[14] = a14;
        state[15] = a15;
        state[16] = a16;
        state[17] = a17;
        state[18] = a18;
        state[19] = a19;
        state[20] = a20;
        state[21] = a21;
        state[22] = a22;
        state[23] = a23;
        state[24] = a24;
    }
}
