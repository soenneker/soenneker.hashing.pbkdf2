using System;
using System.Buffers;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

namespace Soenneker.Hashing.Pbkdf2;

/// <summary>
/// A utility library for Pbkdf2 hashing and verification.
/// </summary>
public static class Pbkdf2HashingUtil
{
    private const string _identifier = "pbkdf2-sha256";
    private const string _identifierPrefix = "$" + _identifier + "$";
    private const string _iterationsParameter = "i";
    private const int _defaultSaltBytes = 16;
    private const int _defaultHashBytes = 32;
    private const int _defaultIterations = 300_000;
    private const int _maxIterations = 2_000_000;
    private const int _minSaltBytes = 8;
    private const int _maxSaltBytes = 64;
    private const int _minHashBytes = 16;
    private const int _maxHashBytes = 128;
    private const int _maxRecordChars = 512;
    private static readonly SearchValues<char> _base64Alphabet = SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int Base64EncodedMaxLen(int byteLen) => (byteLen + 2) / 3 * 4;

    /// <summary>
    /// Span-first hasher that writes a PHC record into <paramref name="dest"/>.
    /// Returns true on success and sets <paramref name="charsWritten"/>.
    /// </summary>
    /// <param name="secret">Plain-text secret to verify.</param>
    /// <param name="dest">Dest for the try hash to span operation.</param>
    /// <param name="charsWritten">Chars Written for the try hash to span operation.</param>
    /// <param name="iterations">PBKDF2 iteration count.</param>
    /// <param name="saltBytes">Salt bytes used by the password hash.</param>
    /// <param name="hashBytes">Hash bytes to encode or verify.</param>
    /// <returns>true if span-first hasher that writes a PHC record into . Returns true on success and sets; otherwise, false.</returns>
    public static bool TryHashToSpan(ReadOnlySpan<char> secret, Span<char> dest, out int charsWritten, int iterations = _defaultIterations,
        int saltBytes = _defaultSaltBytes, int hashBytes = _defaultHashBytes)
    {
        charsWritten = 0;
        if (secret.IsEmpty || !ParametersAreSafe(iterations, saltBytes, hashBytes))
            return false;

        // Precompute worst-case output length to ensure dest is big enough.
        int saltB64Max = Base64EncodedMaxLen(saltBytes);
        int hashB64Max = Base64EncodedMaxLen(hashBytes);
        int needed = _identifier.Length + _iterationsParameter.Length + 15 + saltB64Max + hashB64Max;
        if (dest.Length < needed)
            return false;

        // The parameter limits bound these buffers to 64 and 128 bytes.
        Span<byte> salt = stackalloc byte[saltBytes];
        Span<byte> hash = stackalloc byte[hashBytes];
        try
        {
            RandomNumberGenerator.Fill(salt);
            Derive(secret, salt, hash, iterations);

            _identifierPrefix.AsSpan().CopyTo(dest);
            int position = _identifierPrefix.Length;
            dest[position++] = 'i';
            dest[position++] = '=';
            iterations.TryFormat(dest[position..], out int iterationsWritten, provider: CultureInfo.InvariantCulture);
            position += iterationsWritten;
            dest[position++] = '$';
            position += WriteUnpaddedBase64(salt, dest[position..]);
            dest[position++] = '$';
            position += WriteUnpaddedBase64(hash, dest[position..]);
            charsWritten = position;
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
            CryptographicOperations.ZeroMemory(salt);
        }
    }

    private static void Derive(ReadOnlySpan<char> secret, ReadOnlySpan<byte> salt, Span<byte> hash, int iterations)
    {
        int size = secret.Length <= 128 ? secret.Length * 3 : Encoding.UTF8.GetByteCount(secret);
        byte[]? rented = null;
        Span<byte> password = size <= 512 ? stackalloc byte[size] : (rented = ArrayPool<byte>.Shared.Rent(size)).AsSpan(0, size);
        try
        {
            int written = Encoding.UTF8.GetBytes(secret, password);
            Rfc2898DeriveBytes.Pbkdf2(password[..written], salt, hash, iterations, HashAlgorithmName.SHA256);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            if (rented is not null)
                ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// Convenience wrapper that allocates exactly once for the final string.
    /// </summary>
    /// <param name="secret">Plain-text secret to verify.</param>
    /// <param name="iterations">PBKDF2 iteration count.</param>
    /// <param name="saltBytes">Salt bytes used by the password hash.</param>
    /// <param name="hashBytes">Hash bytes to encode or verify.</param>
    /// <returns>The text produced by hash.</returns>
    public static string Hash(ReadOnlySpan<char> secret, int iterations = _defaultIterations, int saltBytes = _defaultSaltBytes,
        int hashBytes = _defaultHashBytes)
    {
        if (secret.IsEmpty || !ParametersAreSafe(iterations, saltBytes, hashBytes))
            throw new InvalidOperationException("PBKDF2 parameters exceed the supported safety limits.");

        // Compute an upper bound and rent a char buffer
        int saltB64Max = Base64EncodedMaxLen(saltBytes);
        int hashB64Max = Base64EncodedMaxLen(hashBytes);
        int upper = _identifier.Length + _iterationsParameter.Length + 15 + saltB64Max + hashB64Max;

        Span<char> buffer = stackalloc char[upper];
        try
        {
            if (!TryHashToSpan(secret, buffer, out int written, iterations, saltBytes, hashBytes))
                throw new InvalidOperationException("PBKDF2 hash failed.");

            return new string(buffer[..written]);
        }
        finally
        {
            buffer.Clear();
        }
    }

    /// <summary>
    /// Determines whether the Pbkdf2 Hashing h.
    /// </summary>
    /// <param name="secret">Plain-text secret to verify.</param>
    /// <param name="iterations">PBKDF2 iteration count.</param>
    /// <param name="saltBytes">Salt bytes used by the password hash.</param>
    /// <param name="hashBytes">Hash bytes to encode or verify.</param>
    /// <returns>The text produced by hash.</returns>
    public static string Hash(string secret, int iterations = _defaultIterations, int saltBytes = _defaultSaltBytes, int hashBytes = _defaultHashBytes) =>
        Hash(secret.AsSpan(), iterations, saltBytes, hashBytes);

    /// <summary>
    /// Determines whether a value is a supported PBKDF2-SHA256 PHC record.
    /// </summary>
    /// <param name="phc">The PHC record to validate.</param>
    /// <returns><see langword="true"/> when the record has valid PBKDF2-SHA256 syntax, parameters, salt, and hash; otherwise, <see langword="false"/>.</returns>
    public static bool IsValidPhc(ReadOnlySpan<char> phc)
    {
        return TryParsePhc(phc, out ReadOnlySpan<char> salt, out ReadOnlySpan<char> hash, out _) &&
               HasValidDecodedLength(salt, _minSaltBytes, _maxSaltBytes) &&
               HasValidDecodedLength(hash, _minHashBytes, _maxHashBytes);
    }

    /// <summary>
    /// Determines whether a value is a supported PBKDF2-SHA256 PHC record.
    /// </summary>
    /// <param name="phc">The PHC record to validate.</param>
    /// <returns><see langword="true"/> when the record has valid PBKDF2-SHA256 syntax, parameters, salt, and hash; otherwise, <see langword="false"/>.</returns>
    public static bool IsValidPhc(string? phc) => IsValidPhc(phc.AsSpan());

    /// <summary>
    /// Span-first verifier; avoids allocating intermediate strings and never materializes the secret as a string.
    /// </summary>
    /// <param name="secret">Plain-text secret to verify.</param>
    /// <param name="phc">PBKDF2 hash encoded in PHC string format.</param>
    /// <returns>true if span-first verifier; avoids allocating intermediate strings and never materializes the secret as a string; otherwise, false.</returns>
    public static bool Verify(ReadOnlySpan<char> secret, ReadOnlySpan<char> phc)
    {
        if (secret.IsEmpty || !TryParsePhc(phc, out ReadOnlySpan<char> saltB64, out ReadOnlySpan<char> hashB64, out int iterations))
            return false;

        Span<byte> salt = stackalloc byte[_maxSaltBytes];
        Span<byte> expected = stackalloc byte[_maxHashBytes];
        Span<byte> derived = stackalloc byte[_maxHashBytes];
        try
        {
            if (!TryDecodePhcBase64(saltB64, salt, out int saltLen) || !TryDecodePhcBase64(hashB64, expected, out int hashLen) ||
                !ParametersAreSafe(iterations, saltLen, hashLen))
                return false;

            Derive(secret, salt[..saltLen], derived[..hashLen], iterations);
            return CryptographicOperations.FixedTimeEquals(derived[..hashLen], expected[..hashLen]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
            CryptographicOperations.ZeroMemory(expected);
            CryptographicOperations.ZeroMemory(salt);
        }
    }

    /// <summary>
    /// Verifies a secret against a PBKDF2 password hash encoded in PHC format.
    /// </summary>
    /// <param name="secret">Plain-text secret to verify.</param>
    /// <param name="phc">PBKDF2 hash encoded in PHC string format.</param>
    /// <returns>true if the secret matches the encoded hash; otherwise, false.</returns>
    public static bool Verify(string secret, string phc) => Verify(secret.AsSpan(), phc.AsSpan());

    private static bool ParametersAreSafe(int iterations, int saltBytes, int hashBytes) =>
        iterations is >= 1 and <= _maxIterations && saltBytes is >= _minSaltBytes and <= _maxSaltBytes &&
        hashBytes is >= _minHashBytes and <= _maxHashBytes;

    private static bool TryParsePhc(ReadOnlySpan<char> phc, out ReadOnlySpan<char> salt, out ReadOnlySpan<char> hash, out int iterations)
    {
        salt = hash = default;
        iterations = 0;
        const string prefix = _identifierPrefix + "i=";
        if (phc.Length > _maxRecordChars || !phc.StartsWith(prefix, StringComparison.Ordinal))
            return false;

        // This algorithm accepts exactly one iteration parameter and two unpadded Base64 fields.
        ReadOnlySpan<char> fields = phc[prefix.Length..];
        int separator = fields.IndexOf('$');
        if (separator <= 0)
            return false;

        foreach (char digit in fields[..separator])
        {
            if (!char.IsAsciiDigit(digit))
                return false;

            // Check each digit before another multiplication can overflow.
            iterations = iterations * 10 + (digit - '0');
            if (iterations > _maxIterations)
                return false;
        }

        if (iterations == 0)
            return false;

        fields = fields[(separator + 1)..];
        separator = fields.IndexOf('$');
        if (separator <= 0 || separator > Base64EncodedMaxLen(_maxSaltBytes))
            return false;

        salt = fields[..separator];
        hash = fields[(separator + 1)..];
        return !hash.IsEmpty && hash.Length <= Base64EncodedMaxLen(_maxHashBytes);
    }

    private static bool HasValidDecodedLength(ReadOnlySpan<char> value, int minimum, int maximum)
    {
        int decodedMaximum = (value.Length + 3) / 4 * 3;
        Span<byte> decoded = stackalloc byte[decodedMaximum];
        return TryDecodePhcBase64(value, decoded, out int bytesWritten) && bytesWritten >= minimum && bytesWritten <= maximum;
    }

    private static bool TryDecodePhcBase64(ReadOnlySpan<char> value, Span<byte> destination, out int bytesWritten)
    {
        // Convert accepts whitespace and padding, both disallowed in the PHC fields.
        if (value.ContainsAnyExcept(_base64Alphabet))
        {
            bytesWritten = 0;
            return false;
        }

        int padding = (4 - value.Length % 4) % 4;
        if (padding == 0)
            return Convert.TryFromBase64Chars(value, destination, out bytesWritten);

        Span<char> padded = stackalloc char[value.Length + padding];
        value.CopyTo(padded);
        padded[value.Length..].Fill('=');
        return Convert.TryFromBase64Chars(padded, destination, out bytesWritten);
    }

    private static int WriteUnpaddedBase64(ReadOnlySpan<byte> value, Span<char> destination)
    {
        Span<char> encoded = stackalloc char[Base64EncodedMaxLen(value.Length)];
        Convert.TryToBase64Chars(value, encoded, out int written);
        ReadOnlySpan<char> unpadded = encoded[..written].TrimEnd('=');
        unpadded.CopyTo(destination);
        return unpadded.Length;
    }

}
