using System.Security.Cryptography;

namespace Tw.Blowfish.Tests;

// Test data from: http://www.schneier.com/code/vectors.txt

public class CbcTests
{
    [Theory]
    [InlineData("37363534333231204E6F77206973207468652074696D6520666F722000", "6B77B4D63006DEE605B156E27403979358DEB9E7154616D959F1652BD5FF92CC", "0123456789ABCDEFF0E1D2C3B4A59687", "FEDCBA9876543210")]
    public void Encrypt(string plainHex, string expectedCipherHex, string keyHex, string ivHex)
    {
        using BlowfishManaged algorithm = new BlowfishManaged();
        algorithm.Padding = PaddingMode.Zeros;
        algorithm.Mode = CipherMode.CBC;
        algorithm.Key = TestHelper.HexToBytes(keyHex);
        algorithm.IV = TestHelper.HexToBytes(ivHex);

        var cipher = TestHelper.EncryptBytes(algorithm, TestHelper.HexToBytes(plainHex));

        Assert.Equal(TestHelper.HexToBytes(expectedCipherHex), cipher);
    }

    [Theory]
    [InlineData("6B77B4D63006DEE605B156E27403979358DEB9E7154616D959F1652BD5FF92CC", "37363534333231204E6F77206973207468652074696D6520666F7220", "0123456789ABCDEFF0E1D2C3B4A59687", "FEDCBA9876543210")]
    public void Decrypt(string cipherHex, string expectedPlainHex, string keyHex, string ivHex)
    {
        using BlowfishManaged algorithm = new BlowfishManaged();
        algorithm.Padding = PaddingMode.Zeros;
        algorithm.Mode = CipherMode.CBC;
        algorithm.Key = TestHelper.HexToBytes(keyHex);
        algorithm.IV = TestHelper.HexToBytes(ivHex);

        var plain = TestHelper.DecryptBytes(algorithm, TestHelper.HexToBytes(cipherHex));

        // Note: trailing zero removed by decryption.
        Assert.Equal(TestHelper.HexToBytes(expectedPlainHex), plain);
    }
}
