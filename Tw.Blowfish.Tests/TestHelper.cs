using System.Security.Cryptography;

namespace Tw.Blowfish.Tests;

internal static class TestHelper
{
    public static byte[] EncryptBytes(SymmetricAlgorithm algorithm, byte[] plainBytes)
    {
        MemoryStream cipherStream = new MemoryStream();
        using (CryptoStream encryptStream = new CryptoStream(cipherStream, algorithm.CreateEncryptor(), CryptoStreamMode.Write))
        {
            encryptStream.Write(plainBytes, 0, plainBytes.Length);
            encryptStream.FlushFinalBlock();
        }

        cipherStream.Close();
        return cipherStream.ToArray();
    }

    public static byte[] DecryptBytes(SymmetricAlgorithm algorithm, byte[] cipherBytes)
    {
        MemoryStream plainStream = new MemoryStream();
        using (CryptoStream decryptStream = new CryptoStream(plainStream, algorithm.CreateDecryptor(), CryptoStreamMode.Write))
        {
            decryptStream.Write(cipherBytes, 0, cipherBytes.Length);
            decryptStream.FlushFinalBlock();
        }

        plainStream.Close();
        return plainStream.ToArray();
    }

    public static byte[] HexToBytes(string keyHex)
    {
        if (keyHex.Length % 2 != 0) throw new ArgumentException("Hex string must have an even number of characters.");
        var bytes = new byte[keyHex.Length / 2];
        for (var i = 0; i < bytes.Length; i++)
        {
            bytes[i] = byte.Parse(keyHex.AsSpan(i * 2, 2), System.Globalization.NumberStyles.HexNumber);
        }
        return bytes;
    }
}
