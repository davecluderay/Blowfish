using System.Security.Cryptography;

// ReSharper disable InconsistentNaming

namespace Tw.Blowfish
{
    /// <summary>
    /// Managed implementation of the Blowfish symmetric encryption algorithm.
    /// </summary>
    public sealed class BlowfishManaged : SymmetricAlgorithm
    {
        private readonly RandomNumberGenerator _rng = RandomNumberGenerator.Create();

        /// <summary>
        /// Initializes a new instance of the <see cref="BlowfishManaged" /> class.
        /// </summary>
        public BlowfishManaged()
        {
            KeySizeValue = 128;
            BlockSizeValue = 64;
            FeedbackSizeValue = BlockSizeValue;
            LegalBlockSizesValue = [new(64, 64, 8)];
            LegalKeySizesValue = [new(8, 448, 8)];
        }

        /// <summary>
        /// Creates a symmetric <see cref="BlowfishManaged" /> encryptor
        /// object with the specified <see cref="SymmetricAlgorithm.Key" /> and
        /// initialization vector (<see cref="SymmetricAlgorithm.IV" />).
        /// </summary>
        /// <param name="rgbKey">The secret key to be used for the symmetric algorithm.</param>
        /// <param name="rgbIV">The IV to be used for the symmetric algorithm.</param>
        /// <returns>A symmetric <see cref="BlowfishManaged" /> encryptor object.</returns>
        /// <remarks>
        /// Use the <see cref="CreateDecryptor" /> overload with the same signature
        /// to decrypt the result of this method.
        /// </remarks>
        public override ICryptoTransform CreateEncryptor(byte[] rgbKey, byte[] rgbIV)
        {
            if (ModeValue is not CipherMode.CBC and not CipherMode.ECB)
            {
                throw new CryptographicException($"Unsupported cipher mode: {ModeValue}");
            }

            if (rgbKey == null)
            {
                GenerateKey();
            }

            if (ModeValue == CipherMode.CBC && rgbIV == null)
            {
                GenerateIV();
            }

            return new BlowfishManagedTransform(rgbKey, rgbIV, ModeValue, PaddingValue, TransformMode.Encrypt);
        }

        /// <summary>
        /// Creates a symmetric <see cref="BlowfishManaged" /> decryptor
        /// object with the specified <see cref="SymmetricAlgorithm.Key" /> and
        /// initialization vector (<see cref="SymmetricAlgorithm.IV" />).
        /// </summary>
        /// <param name="rgbKey">The secret key to be used for the symmetric algorithm.</param>
        /// <param name="rgbIV">The IV to be used for the symmetric algorithm.</param>
        /// <returns>A symmetric <see cref="BlowfishManaged" /> decryptor object.</returns>
        /// <remarks>
        /// This method decrypts an encrypted message created using the <see cref="CreateEncryptor" />
        /// overload with the same signature.
        /// </remarks>
        public override ICryptoTransform CreateDecryptor(byte[] rgbKey, byte[] rgbIV)
        {
            if (ModeValue is not CipherMode.CBC and not CipherMode.ECB)
            {
                throw new CryptographicException($"Unsupported cipher mode: {ModeValue}");
            }

            if (rgbKey == null)
            {
                GenerateKey();
            }

            if (ModeValue == CipherMode.CBC && rgbIV == null)
            {
                GenerateIV();
            }

            return new BlowfishManagedTransform(rgbKey, rgbIV, ModeValue, PaddingValue, TransformMode.Decrypt);
        }

        /// <summary>
        /// Generates a random <see cref="SymmetricAlgorithm.Key" /> to be
        /// used for the algorithm.
        /// </summary>
        /// <remarks>Use this method to generate a random key when none is specified.</remarks>
        public override void GenerateKey()
        {
            KeyValue = new byte[checked((uint)KeySizeValue / 8)];
            _rng.GetBytes(KeyValue);
        }

        /// <summary>
        /// Generates a random initialization vector (<see cref="SymmetricAlgorithm.IV" />)
        /// to be used for the algorithm.
        /// </summary>
        /// <remarks>Use this method to generate a random IV when none is specified.</remarks>
        public override void GenerateIV()
        {
            IVValue = new byte[checked((uint)BlockSizeValue / 8)];
            _rng.GetBytes(IV);
        }

        internal enum TransformMode
        {
            Encrypt,
            Decrypt
        }
    }
}
