using System;
using System.Security.Cryptography;
using Shadowsocks.Encryption.Exception;

namespace Shadowsocks.Encryption.AEAD2022
{
    /// <summary>
    /// Production AEAD-2022 cryptographic backend using libsscrypto.dll (OpenSSL + libsodium) and .NET Aes (ECB).
    /// </summary>
    public sealed class OpenSSLAEAD2022Crypto : IAEAD2022Crypto
    {
        public static readonly OpenSSLAEAD2022Crypto Instance = new OpenSSLAEAD2022Crypto();

        private const int TAG_LEN = 16;
        private const int NONCE_LEN = 12;

        private OpenSSLAEAD2022Crypto()
        {
        }

        public IAEAD2022AeadContext CreateAeadContext(string cipherName, byte[] key, bool isEncrypt)
        {
            return new OpenSSLAeadContext(cipherName, key, isEncrypt);
        }

        public void EncryptAesEcbBlock(byte[] key, byte[] input, int inputOffset, byte[] output, int outputOffset)
        {
            using (var aes = Aes.Create())
            {
                aes.Key = key;
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                using (var enc = aes.CreateEncryptor())
                {
                    enc.TransformBlock(input, inputOffset, 16, output, outputOffset);
                }
            }
        }

        public void DecryptAesEcbBlock(byte[] key, byte[] input, int inputOffset, byte[] output, int outputOffset)
        {
            using (var aes = Aes.Create())
            {
                aes.Key = key;
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                using (var dec = aes.CreateDecryptor())
                {
                    dec.TransformBlock(input, inputOffset, 16, output, outputOffset);
                }
            }
        }

        public void EncryptXChaCha20Poly1305(byte[] key32, byte[] nonce24, byte[] plaintext, int plainOffset, int plainLen, byte[] ciphertext, int cipherOffset)
        {
            byte[] plainBuf = SliceIfNeeded(plaintext, plainOffset, plainLen);
            byte[] cipherBuf = cipherOffset == 0 && ciphertext.Length >= plainLen + TAG_LEN
                ? ciphertext
                : new byte[plainLen + TAG_LEN];

            ulong clen = 0;
            int ret = Sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
                cipherBuf, ref clen,
                plainBuf, (ulong)plainLen,
                null, 0,
                null, nonce24, key32);

            if (ret != 0)
            {
                throw new CryptoErrorException($"sodium xchacha20poly1305 encrypt failed: {ret}");
            }

            if (!ReferenceEquals(cipherBuf, ciphertext))
            {
                Buffer.BlockCopy(cipherBuf, 0, ciphertext, cipherOffset, (int)clen);
            }
        }

        public void DecryptXChaCha20Poly1305(byte[] key32, byte[] nonce24, byte[] ciphertext, int cipherOffset, int cipherLen, byte[] plaintext, int plainOffset)
        {
            if (cipherLen < TAG_LEN)
            {
                throw new CryptoErrorException("ciphertext shorter than tag");
            }

            byte[] cipherBuf = SliceIfNeeded(ciphertext, cipherOffset, cipherLen);
            byte[] plainBuf = plainOffset == 0 && plaintext.Length >= cipherLen - TAG_LEN
                ? plaintext
                : new byte[cipherLen - TAG_LEN];

            ulong plen = 0;
            int ret = Sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
                plainBuf, ref plen,
                null,
                cipherBuf, (ulong)cipherLen,
                null, 0,
                nonce24, key32);

            if (ret != 0)
            {
                throw new CryptoErrorException($"sodium xchacha20poly1305 decrypt failed: {ret}");
            }

            if (!ReferenceEquals(plainBuf, plaintext))
            {
                Buffer.BlockCopy(plainBuf, 0, plaintext, plainOffset, (int)plen);
            }
        }

        private static byte[] SliceIfNeeded(byte[] src, int offset, int len)
        {
            if (offset == 0 && src.Length == len)
            {
                return src;
            }
            byte[] copy = new byte[len];
            Buffer.BlockCopy(src, offset, copy, 0, len);
            return copy;
        }

        private sealed class OpenSSLAeadContext : IAEAD2022AeadContext
        {
            private IntPtr _ctx;
            private readonly bool _isEncrypt;
            private bool _disposed;
            private readonly object _lock = new object();

            public OpenSSLAeadContext(string cipherName, byte[] key, bool isEncrypt)
            {
                _isEncrypt = isEncrypt;
                IntPtr cipherInfo = OpenSSL.GetCipherInfo(cipherName);
                if (cipherInfo == IntPtr.Zero)
                {
                    throw new System.Exception($"openssl: cipher {cipherName} not found");
                }

                _ctx = OpenSSL.EVP_CIPHER_CTX_new();
                if (_ctx == IntPtr.Zero)
                {
                    throw new System.Exception("openssl: fail to create ctx");
                }

                int mode = isEncrypt ? OpenSSL.OPENSSL_ENCRYPT : OpenSSL.OPENSSL_DECRYPT;
                if (OpenSSL.EVP_CipherInit_ex(_ctx, cipherInfo, IntPtr.Zero, null, null, mode) != 1)
                {
                    throw new System.Exception("openssl: fail to init ctx");
                }
                if (OpenSSL.EVP_CIPHER_CTX_set_key_length(_ctx, key.Length) != 1)
                {
                    throw new System.Exception("openssl: fail to set key length");
                }
                if (OpenSSL.EVP_CIPHER_CTX_ctrl(_ctx, OpenSSL.EVP_CTRL_AEAD_SET_IVLEN, NONCE_LEN, IntPtr.Zero) != 1)
                {
                    throw new System.Exception("openssl: fail to set AEAD nonce length");
                }
                if (OpenSSL.EVP_CipherInit_ex(_ctx, IntPtr.Zero, IntPtr.Zero, key, null, mode) != 1)
                {
                    throw new System.Exception("openssl: cannot set key");
                }
                OpenSSL.EVP_CIPHER_CTX_set_padding(_ctx, 0);
            }

            public void Encrypt(byte[] nonce12, byte[] plaintext, int plainOffset, int plainLen, byte[] ciphertext, int cipherOffset)
            {
                if (!_isEncrypt) throw new InvalidOperationException("Context initialized for decrypt");
                lock (_lock)
                {
                    OpenSSL.SetCtxNonce(_ctx, nonce12, true);
                    byte[] plainBuf = SliceIfNeeded(plaintext, plainOffset, plainLen);
                    byte[] cipherBuf = cipherOffset == 0 && ciphertext.Length >= plainLen + TAG_LEN
                        ? ciphertext
                        : new byte[plainLen + TAG_LEN];

                    int tmpLen = 0;
                    if (OpenSSL.EVP_CipherUpdate(_ctx, cipherBuf, out tmpLen, plainBuf, plainLen) != 1)
                    {
                        throw new CryptoErrorException("openssl: fail to encrypt AEAD");
                    }
                    int clen = tmpLen;

                    if (OpenSSL.EVP_CipherFinal_ex(_ctx, cipherBuf, ref tmpLen) != 1)
                    {
                        throw new CryptoErrorException("openssl: fail to finalize AEAD");
                    }
                    if (tmpLen > 0)
                    {
                        throw new System.Exception("openssl: unexpected output in finalize");
                    }

                    byte[] tagBuf = new byte[TAG_LEN];
                    OpenSSL.AEADGetTag(_ctx, tagBuf, TAG_LEN);
                    Buffer.BlockCopy(tagBuf, 0, cipherBuf, clen, TAG_LEN);

                    if (!ReferenceEquals(cipherBuf, ciphertext))
                    {
                        Buffer.BlockCopy(cipherBuf, 0, ciphertext, cipherOffset, clen + TAG_LEN);
                    }
                }
            }

            public void Decrypt(byte[] nonce12, byte[] ciphertext, int cipherOffset, int cipherLen, byte[] plaintext, int plainOffset)
            {
                if (_isEncrypt) throw new InvalidOperationException("Context initialized for encrypt");
                if (cipherLen < TAG_LEN)
                {
                    throw new CryptoErrorException("ciphertext shorter than tag");
                }

                lock (_lock)
                {
                    OpenSSL.SetCtxNonce(_ctx, nonce12, false);
                    int bodyLen = cipherLen - TAG_LEN;
                    byte[] cipherBuf = SliceIfNeeded(ciphertext, cipherOffset, bodyLen);
                    byte[] tagBuf = new byte[TAG_LEN];
                    Buffer.BlockCopy(ciphertext, cipherOffset + bodyLen, tagBuf, 0, TAG_LEN);

                    OpenSSL.AEADSetTag(_ctx, tagBuf, TAG_LEN);

                    byte[] plainBuf = plainOffset == 0 && plaintext.Length >= bodyLen
                        ? plaintext
                        : new byte[bodyLen];

                    int tmpLen = 0;
                    if (OpenSSL.EVP_CipherUpdate(_ctx, plainBuf, out tmpLen, cipherBuf, bodyLen) != 1)
                    {
                        throw new CryptoErrorException("openssl: fail to decrypt AEAD");
                    }
                    int plen = tmpLen;

                    int ret = OpenSSL.EVP_CipherFinal_ex(_ctx, plainBuf, ref tmpLen);
                    if (ret <= 0)
                    {
                        throw new CryptoErrorException($"openssl: AEAD auth failed (ret={ret})");
                    }
                    if (tmpLen > 0)
                    {
                        throw new System.Exception("openssl: unexpected output in finalize");
                    }

                    if (!ReferenceEquals(plainBuf, plaintext))
                    {
                        Buffer.BlockCopy(plainBuf, 0, plaintext, plainOffset, plen);
                    }
                }
            }

            public void Dispose()
            {
                Dispose(true);
                GC.SuppressFinalize(this);
            }

            ~OpenSSLAeadContext()
            {
                Dispose(false);
            }

            private void Dispose(bool disposing)
            {
                lock (_lock)
                {
                    if (_disposed) return;
                    _disposed = true;
                    if (_ctx != IntPtr.Zero)
                    {
                        OpenSSL.EVP_CIPHER_CTX_free(_ctx);
                        _ctx = IntPtr.Zero;
                    }
                }
            }
        }
    }
}
