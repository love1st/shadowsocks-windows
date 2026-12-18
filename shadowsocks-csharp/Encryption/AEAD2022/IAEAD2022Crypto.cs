using System;

namespace Shadowsocks.Encryption.AEAD2022
{
    public interface IAEAD2022AeadContext : IDisposable
    {
        void Encrypt(byte[] nonce12, byte[] plaintext, int plainOffset, int plainLen, byte[] ciphertext, int cipherOffset);
        void Decrypt(byte[] nonce12, byte[] ciphertext, int cipherOffset, int cipherLen, byte[] plaintext, int plainOffset);
    }

    public interface IAEAD2022Crypto
    {
        IAEAD2022AeadContext CreateAeadContext(string cipherName, byte[] key, bool isEncrypt);
        void EncryptAesEcbBlock(byte[] key, byte[] input, int inputOffset, byte[] output, int outputOffset);
        void DecryptAesEcbBlock(byte[] key, byte[] input, int inputOffset, byte[] output, int outputOffset);
        void EncryptXChaCha20Poly1305(byte[] key32, byte[] nonce24, byte[] plaintext, int plainOffset, int plainLen, byte[] ciphertext, int cipherOffset);
        void DecryptXChaCha20Poly1305(byte[] key32, byte[] nonce24, byte[] ciphertext, int cipherOffset, int cipherLen, byte[] plaintext, int plainOffset);
    }
}
