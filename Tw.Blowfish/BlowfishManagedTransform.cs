using System;
using System.Security.Cryptography;

namespace Tw.Blowfish;

internal sealed class BlowfishManagedTransform : ICryptoTransform
{
    private const int ParrayEntries = 18;
    private const int SboxEntries = 256;
    private const int BlockSizeBytes = 8;

    private readonly BlowfishManaged.TransformMode _transformMode;
    private readonly PaddingMode _paddingMode;
    private readonly CipherMode _cipherMode;
    private bool _disposed;
    private uint[] _pArray;
    private uint[] _sBox1;
    private uint[] _sBox2;
    private uint[] _sBox3;
    private uint[] _sBox4;
    private uint _ivHigh;
    private uint _ivLow;

    public bool CanReuseTransform => true;
    public bool CanTransformMultipleBlocks => true;
    public int InputBlockSize => 64;
    public int OutputBlockSize => 64;

    #pragma warning disable CS8618
    public BlowfishManagedTransform(byte[] key, byte[] iv, CipherMode cipherMode, PaddingMode paddingMode, BlowfishManaged.TransformMode transformMode)
    {
        _cipherMode = cipherMode;
        _paddingMode = paddingMode;
        _transformMode = transformMode;

        DeriveSubkeys(key);
        if (_cipherMode == CipherMode.CBC)
        {
            InitialiseIv(iv);
        }
    }
    #pragma warning restore CS8618

    ~BlowfishManagedTransform()
    {
        Dispose(false);
    }

    private void DeriveSubkeys(byte[] key)
    {
        if (key == null || key.Length == 0) throw new ArgumentNullException(nameof(key));

        // Initialise the p-array and (with hexadecimal digits of PI), XORing the
        // key over the p-array at the same time.
        _pArray = new uint[ParrayEntries];
        int keyPos = 0;
        for (int inx = 0; inx < _pArray.Length; inx++)
        {
            // Determine the next 32-bit key word to XOR with this p-array entry.
            uint word = 0;
            for (int jnx = 0; jnx < 4; jnx++)
            {
                word = (word << 8) | key[keyPos];

                if (++keyPos == key.Length)
                {
                    keyPos = 0;
                }
            }

            _pArray[inx] = BoxInitializationData.ParrayInit[inx] ^ word;
        }

        // Initialise the s-boxes (with the subsequent hexadecimal digits of PI).
        _sBox1 = new uint[SboxEntries];
        _sBox2 = new uint[SboxEntries];
        _sBox3 = new uint[SboxEntries];
        _sBox4 = new uint[SboxEntries];
        for (int inx = 0; inx < SboxEntries; inx++)
        {
            _sBox1[inx] = BoxInitializationData.SboxInit1[inx];
            _sBox2[inx] = BoxInitializationData.SboxInit2[inx];
            _sBox3[inx] = BoxInitializationData.SboxInit3[inx];
            _sBox4[inx] = BoxInitializationData.SboxInit4[inx];
        }

        // Repeatedly encrypt a block, starting with the all zero string
        // and replacing sequential pairs of p-array/s-box elements with
        // the cipher as we go.
        uint blockHigh = 0;
        uint blockLow = 0;

        for (int inx = 0; inx < ParrayEntries; inx += 2)
        {
            EncryptEcb(ref blockHigh, ref blockLow);
            _pArray[inx] = blockHigh;
            _pArray[inx + 1] = blockLow;
        }

        for (int inx = 0; inx < SboxEntries; inx += 2)
        {
            EncryptEcb(ref blockHigh, ref blockLow);
            _sBox1[inx] = blockHigh;
            _sBox1[inx + 1] = blockLow;
        }

        for (int inx = 0; inx < SboxEntries; inx += 2)
        {
            EncryptEcb(ref blockHigh, ref blockLow);
            _sBox2[inx] = blockHigh;
            _sBox2[inx + 1] = blockLow;
        }

        for (int inx = 0; inx < SboxEntries; inx += 2)
        {
            EncryptEcb(ref blockHigh, ref blockLow);
            _sBox3[inx] = blockHigh;
            _sBox3[inx + 1] = blockLow;
        }

        for (int inx = 0; inx < SboxEntries; inx += 2)
        {
            EncryptEcb(ref blockHigh, ref blockLow);
            _sBox4[inx] = blockHigh;
            _sBox4[inx + 1] = blockLow;
        }
    }

    private void InitialiseIv(byte[] iv)
    {
        _ivHigh =
            ((uint)iv[0] << 24) |
            ((uint)iv[1] << 16) |
            ((uint)iv[2] << 8) |
            iv[3];

        _ivLow =
            ((uint)iv[4] << 24) |
            ((uint)iv[5] << 16) |
            ((uint)iv[6] << 8) |
            iv[7];
    }

    private void Encrypt(ref uint highRef, ref uint lowRef)
    {
        if (_cipherMode == CipherMode.CBC)
        {
            EncryptCbc(ref highRef, ref lowRef);
        }
        else
        {
            EncryptEcb(ref highRef, ref lowRef);
        }
    }

    private void Decrypt(ref uint highRef, ref uint lowRef)
    {
        if (_cipherMode == CipherMode.CBC)
        {
            DecryptCbc(ref highRef, ref lowRef);
        }
        else
        {
            DecryptEcb(ref highRef, ref lowRef);
        }
    }

    private void EncryptCbc(ref uint highRef, ref uint lowRef)
    {
        highRef ^= _ivHigh;
        lowRef ^= _ivLow;

        EncryptEcb(ref highRef, ref lowRef);

        _ivHigh = highRef;
        _ivLow = lowRef;
    }

    private void DecryptCbc(ref uint highRef, ref uint lowRef)
    {
        uint newIvHigh = highRef;
        uint newIvLow = lowRef;

        DecryptEcb(ref highRef, ref lowRef);

        highRef ^= _ivHigh;
        lowRef ^= _ivLow;

        _ivHigh = newIvHigh;
        _ivLow = newIvLow;
    }

    private void EncryptEcb(ref uint highRef, ref uint lowRef)
    {
        // Copy to local variables.
        uint high = highRef;
        uint low = lowRef;

        // Use local box references too.
        uint[] sBox1 = _sBox1;
        uint[] sBox2 = _sBox2;
        uint[] sBox3 = _sBox3;
        uint[] sBox4 = _sBox4;
        uint[] pArray = _pArray;

        //	// Encrypt the block (with looping and swapping - see http://www.schneier.com/paper-blowfish-fse.html).
        //	for (int inx = 0; inx < 16; inx++)
        //	{
        //		high ^= pArray[inx];
        //		low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]);
        //		low ^= high; high ^= low; low ^= high; // Swap low and high.
        //	}
        //	low ^= high; high ^= low; low ^= high; // Swap low and high.
        //
        //	// Finalise and copy back to the reference arguments.
        //	lowRef = low ^ pArray[16];
        //	highRef = high ^ pArray[17];

        // Encrypt the block (the loop has been unrolled and high/low swapping has been removed for performance).
        high ^= pArray[0];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[1];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]) ^ pArray[2];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[3];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]) ^ pArray[4];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[5];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]) ^ pArray[6];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[7];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]) ^ pArray[8];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[9];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]) ^ pArray[10];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[11];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]) ^ pArray[12];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[13];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]) ^ pArray[14];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[15];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]);

        // Finalise and copy back to the reference arguments.
        lowRef = high ^ pArray[16];
        highRef = low ^ pArray[17];
    }

    private void DecryptEcb(ref uint highRef, ref uint lowRef)
    {
        // Copy to local variables.
        uint high = highRef;
        uint low = lowRef;

        // Use local box references too.
        uint[] sBox1 = _sBox1;
        uint[] sBox2 = _sBox2;
        uint[] sBox3 = _sBox3;
        uint[] sBox4 = _sBox4;
        uint[] pArray = _pArray;

        //	// Decrypt the block (with looping and swapping - see http://www.schneier.com/paper-blowfish-fse.html).
        //	for (int inx = 17; inx > 1; inx--)
        //	{
        //		high ^= pArray[inx];
        //		low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]);
        //		low ^= high; high ^= low; low ^= high; // Swap low and high.
        //	}
        //	low ^= high; high ^= low; low ^= high; // Swap low and high.
        //
        //	// Finalise and copy back to the reference arguments.
        //	lowRef = low ^ pArray[1];
        //	highRef = high ^ pArray[0];

        // Decrypt the block (the loop has been unrolled and high/low swapping has been removed for performance).
        high ^= pArray[17];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[16];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]) ^ pArray[15];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[14];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]) ^ pArray[13];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[12];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]) ^ pArray[11];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[10];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]) ^ pArray[9];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[8];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]) ^ pArray[7];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[6];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]) ^ pArray[5];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[4];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]) ^ pArray[3];
        low ^= (((sBox1[high >> 24] + sBox2[(high >> 16) & 0xFF]) ^ sBox3[(high >> 8) & 0xFF]) + sBox4[high & 0xFF]) ^ pArray[2];
        high ^= (((sBox1[low >> 24] + sBox2[(low >> 16) & 0xFF]) ^ sBox3[(low >> 8) & 0xFF]) + sBox4[low & 0xFF]);

        // Finalise and copy back to the reference arguments.
        lowRef = high ^ pArray[1];
        highRef = low ^ pArray[0];
    }

    public byte[] TransformFinalBlock(byte[] inputBuffer, int inputOffset, int inputCount)
    {
        if (_disposed) throw new ObjectDisposedException(typeof(BlowfishManagedTransform).FullName);
        if (inputBuffer == null) throw new ArgumentNullException(nameof(inputBuffer));
        if (inputOffset < 0) throw new ArgumentOutOfRangeException(nameof(inputOffset));
        if (inputCount < 0) throw new ArgumentOutOfRangeException(nameof(inputCount));

        if (_transformMode == BlowfishManaged.TransformMode.Encrypt)
        {
            // Pad.
            byte[] paddedData = GetPaddedData(inputBuffer, inputOffset, inputCount, _paddingMode);

            // Encrypt.
            byte[] outputBuffer = new byte[paddedData.Length];
            TransformBlock(paddedData, 0, paddedData.Length, outputBuffer, 0);

            // Return.
            return outputBuffer;
        }
        else
        {
            // Decrypt.
            byte[] outputBuffer = new byte[inputCount];
            TransformBlock(inputBuffer, inputOffset, inputCount, outputBuffer, 0);

            // Unpad.
            byte[] unpaddedData = GetUnpaddedData(outputBuffer, _paddingMode);

            // Return.
            return unpaddedData;
        }
    }

    public int TransformBlock(byte[] inputBuffer, int inputOffset, int inputCount, byte[] outputBuffer, int outputOffset)
    {
        if (_disposed) throw new ObjectDisposedException(typeof(BlowfishManagedTransform).FullName);
        if (inputBuffer == null) throw new ArgumentNullException(nameof(inputBuffer));
        if (outputBuffer == null) throw new ArgumentNullException(nameof(outputBuffer));
        if (inputOffset < 0) throw new ArgumentOutOfRangeException(nameof(inputOffset));
        if (inputCount < 0 || inputCount % BlockSizeBytes != 0) throw new ArgumentException($"The {nameof(inputCount)} argument must be non-negative and aligned to the block size.");
        if (inputBuffer.Length - inputCount < inputOffset) throw new ArgumentException($"The {nameof(inputOffset)} and {nameof(inputCount)} arguments are invalid for the specified {nameof(inputBuffer)}.");
        if (outputBuffer.Length - inputCount < outputOffset) throw new ArgumentException($"The {nameof(outputOffset)} and {nameof(inputCount)} arguments are invalid for the specified {nameof(outputBuffer)}.");

        // Get the count in blocks.
        int blockCount = inputCount / BlockSizeBytes;

        for (int inx = 0; inx < blockCount; inx++)
        {
            // Load the block bytes from the input buffer into two 32-bit words.
            uint high = (((uint)inputBuffer[inputOffset]) << 24) |
                        (((uint)inputBuffer[inputOffset + 1]) << 16) |
                        (((uint)inputBuffer[inputOffset + 2]) << 8) |
                        inputBuffer[inputOffset + 3];

            uint low = (((uint)inputBuffer[inputOffset + 4]) << 24) |
                       (((uint)inputBuffer[inputOffset + 5]) << 16) |
                       (((uint)inputBuffer[inputOffset + 6]) << 8) |
                       inputBuffer[inputOffset + 7];

            // Transform these 32-bit words.
            if (_transformMode == BlowfishManaged.TransformMode.Encrypt)
            {
                Encrypt(ref high, ref low);
            }
            else
            {
                Decrypt(ref high, ref low);
            }

            // Load the transformed words into the output buffer.
            outputBuffer[outputOffset] = (byte)(high >> 24);
            outputBuffer[outputOffset + 1] = (byte)(high >> 16);
            outputBuffer[outputOffset + 2] = (byte)(high >> 8);
            outputBuffer[outputOffset + 3] = (byte)high;
            outputBuffer[outputOffset + 4] = (byte)(low >> 24);
            outputBuffer[outputOffset + 5] = (byte)(low >> 16);
            outputBuffer[outputOffset + 6] = (byte)(low >> 8);
            outputBuffer[outputOffset + 7] = (byte)low;

            // Move on to the next block.
            inputOffset += BlockSizeBytes;
            outputOffset += BlockSizeBytes;
        }

        return inputCount;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }
    }

    private void Dispose(bool disposing)
    {
        if (disposing)
        {
            Array.Clear(_pArray, 0, _pArray.Length);
            Array.Clear(_sBox1, 0, _sBox1.Length);
            Array.Clear(_sBox2, 0, _sBox2.Length);
            Array.Clear(_sBox3, 0, _sBox3.Length);
            Array.Clear(_sBox4, 0, _sBox4.Length);
            _ivHigh = 0;
            _ivLow = 0;
            _disposed = true;
        }
    }

    private static byte[] GetPaddedData(byte[] dataToPad, int offset, int count, PaddingMode paddingMode)
    {
        // Deal with no-padding cases first.
        switch (paddingMode)
        {
            case PaddingMode.None:
            {
                if (count == 0) return [];
                if (count % BlockSizeBytes != 0) throw new ArgumentException("The data must be aligned to block size boundaries when no padding is specified.");

                var returnData = new byte[count];
                Array.Copy(dataToPad, offset, returnData, 0, count);
                return returnData;
            }
            case PaddingMode.Zeros:
            {
                if (count == 0) return [];

                // Work out the padded length.
                int extraBytes = count % BlockSizeBytes;
                int paddingBytes = (BlockSizeBytes - extraBytes) % BlockSizeBytes;
                int paddedLength = count + paddingBytes;

                // Copy the data to a new buffer of the appropriate length.
                // Any remaining elements are initialised to zero anyway.
                byte[] paddedData = new byte[paddedLength];
                Array.Copy(dataToPad, offset, paddedData, 0, count);
                return paddedData;
            }
            case PaddingMode.PKCS7:
            {
                // Work out the padded length.
                int extraBytes = count % BlockSizeBytes;
                int paddingBytes = BlockSizeBytes - extraBytes;
                int paddedLength = count + paddingBytes;

                // Copy the data to a new buffer of the appropriate length.
                byte[] paddedData = new byte[paddedLength];
                Array.Copy(dataToPad, offset, paddedData, 0, count);

                // Pad with the padding-bytes value.
                for (int inx = count; inx < paddedLength; inx++)
                {
                    paddedData[inx] = (byte)paddingBytes;
                }

                return paddedData;
            }
            default:
            {
                throw new ArgumentException($"Unrecognised padding mode: {paddingMode}");
            }
        }
    }

    private static byte[] GetUnpaddedData(byte[] dataToUnpad, PaddingMode paddingMode)
    {
        // Determine how much padding to remove.
        int originalLength = 0;
        switch (paddingMode)
        {
            case PaddingMode.None:
            {
                // Unpadded already.
                originalLength = dataToUnpad.Length;
                break;
            }
            case PaddingMode.PKCS7:
            {
                // Padded with padding-bytes value.
                originalLength = dataToUnpad.Length - dataToUnpad[dataToUnpad.Length - 1];
                break;
            }
            case PaddingMode.Zeros:
            {
                // Padded with zeros.
                for (int inx = dataToUnpad.Length - 1; inx >= 0; inx--)
                {
                    if (dataToUnpad[inx] != 0)
                    {
                        originalLength = inx + 1;
                        break;
                    }
                }

                break;
            }
        }

        // Create a buffer and copy the data to it minus the padding, then return it.
        byte[] unpaddedData = new byte[originalLength];
        Array.Copy(dataToUnpad, 0, unpaddedData, 0, originalLength);
        return unpaddedData;
    }
}
