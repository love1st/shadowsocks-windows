using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Newtonsoft.Json;

namespace Shadowsocks.Model
{
    /// <summary>
    /// Reads and writes an embedded Configuration appended as a PE overlay at the end of Shadowsocks.exe.
    /// Supports both unencrypted obfuscated mode ("SS2022CF") and passphrase-protected AES-256-CBC + HMAC-SHA256 mode ("SS2022PW").
    /// </summary>
    public static class OverlayConfig
    {
        private static readonly byte[] MagicPlain = Encoding.ASCII.GetBytes("SS2022CF");
        private static readonly byte[] MagicProtected = Encoding.ASCII.GetBytes("SS2022PW");
        private const int FooterSize = 16; // 8-byte length + 8-byte magic
        private const int Pbkdf2Iterations = 100000;
        private const int SaltSize = 16;
        private const int IvSize = 16;
        private const int HmacSize = 32;

        /// <summary>
        /// Holds the decrypted configuration in memory after the user enters the startup passphrase.
        /// </summary>
        public static Configuration UnlockedConfig { get; set; }

        private static byte[] DeriveMask(int length)
        {
            byte[] key;
            using (var sha = SHA256.Create())
            {
                key = sha.ComputeHash(MagicPlain);
            }
            byte[] result = new byte[length];
            for (int i = 0; i < length; i++)
            {
                result[i] = key[i % key.Length];
            }
            return result;
        }

        private static byte[] Transform(byte[] data)
        {
            byte[] mask = DeriveMask(data.Length);
            byte[] output = new byte[data.Length];
            for (int i = 0; i < data.Length; i++)
            {
                output[i] = (byte)(data[i] ^ mask[i]);
            }
            return output;
        }

        private static void DeriveKeys(string passphrase, byte[] salt, out byte[] aesKey, out byte[] hmacKey)
        {
            using (var kdf = new Rfc2898DeriveBytes(passphrase, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256))
            {
                byte[] keyMaterial = kdf.GetBytes(64);
                aesKey = new byte[32];
                hmacKey = new byte[32];
                Buffer.BlockCopy(keyMaterial, 0, aesKey, 0, 32);
                Buffer.BlockCopy(keyMaterial, 32, hmacKey, 0, 32);
            }
        }

        private static byte[] EncryptWithPassphrase(byte[] plainBytes, string passphrase)
        {
            byte[] salt = new byte[SaltSize];
            byte[] iv = new byte[IvSize];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(salt);
                rng.GetBytes(iv);
            }

            DeriveKeys(passphrase, salt, out byte[] aesKey, out byte[] hmacKey);

            byte[] cipherBytes;
            using (var aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.Key = aesKey;
                aes.IV = iv;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                using (var enc = aes.CreateEncryptor())
                {
                    cipherBytes = enc.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
                }
            }

            int dataLen = SaltSize + IvSize + cipherBytes.Length;
            byte[] result = new byte[dataLen + HmacSize];
            Buffer.BlockCopy(salt, 0, result, 0, SaltSize);
            Buffer.BlockCopy(iv, 0, result, SaltSize, IvSize);
            Buffer.BlockCopy(cipherBytes, 0, result, SaltSize + IvSize, cipherBytes.Length);

            using (var hmac = new HMACSHA256(hmacKey))
            {
                byte[] tag = hmac.ComputeHash(result, 0, dataLen);
                Buffer.BlockCopy(tag, 0, result, dataLen, HmacSize);
            }

            return result;
        }

        private static bool TryDecryptWithPassphrase(byte[] payload, string passphrase, out byte[] plainBytes)
        {
            plainBytes = null;
            if (payload == null || payload.Length <= SaltSize + IvSize + HmacSize || string.IsNullOrEmpty(passphrase))
            {
                return false;
            }

            byte[] salt = new byte[SaltSize];
            byte[] iv = new byte[IvSize];
            int cipherLen = payload.Length - SaltSize - IvSize - HmacSize;
            byte[] cipherBytes = new byte[cipherLen];

            Buffer.BlockCopy(payload, 0, salt, 0, SaltSize);
            Buffer.BlockCopy(payload, SaltSize, iv, 0, IvSize);
            Buffer.BlockCopy(payload, SaltSize + IvSize, cipherBytes, 0, cipherLen);

            DeriveKeys(passphrase, salt, out byte[] aesKey, out byte[] hmacKey);

            int dataLen = SaltSize + IvSize + cipherLen;
            using (var hmac = new HMACSHA256(hmacKey))
            {
                byte[] expectedTag = hmac.ComputeHash(payload, 0, dataLen);
                int diff = 0;
                for (int i = 0; i < HmacSize; i++)
                {
                    diff |= expectedTag[i] ^ payload[dataLen + i];
                }
                if (diff != 0)
                {
                    return false;
                }
            }

            using (var aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.Key = aesKey;
                aes.IV = iv;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                using (var dec = aes.CreateDecryptor())
                {
                    plainBytes = dec.TransformFinalBlock(cipherBytes, 0, cipherBytes.Length);
                    return true;
                }
            }
        }

        private static bool ReadFooter(string exePath, out long payloadLen, out bool isProtected)
        {
            payloadLen = 0;
            isProtected = false;
            if (string.IsNullOrEmpty(exePath) || !File.Exists(exePath))
            {
                return false;
            }

            try
            {
                using (var fs = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    if (fs.Length <= FooterSize)
                    {
                        return false;
                    }
                    fs.Seek(-FooterSize, SeekOrigin.End);
                    byte[] footer = new byte[FooterSize];
                    if (fs.Read(footer, 0, FooterSize) != FooterSize)
                    {
                        return false;
                    }

                    bool matchPlain = true;
                    bool matchProtected = true;
                    for (int i = 0; i < 8; i++)
                    {
                        if (footer[8 + i] != MagicPlain[i]) matchPlain = false;
                        if (footer[8 + i] != MagicProtected[i]) matchProtected = false;
                    }

                    if (!matchPlain && !matchProtected)
                    {
                        return false;
                    }

                    payloadLen = BitConverter.ToInt64(footer, 0);
                    isProtected = matchProtected;
                    return payloadLen > 0 && payloadLen <= fs.Length - FooterSize;
                }
            }
            catch
            {
                return false;
            }
        }

        public static bool HasEmbeddedOverlay(string exePath)
        {
            return ReadFooter(exePath, out _, out _);
        }

        public static bool HasPassphraseProtectedOverlay(string exePath)
        {
            return ReadFooter(exePath, out _, out bool isProtected) && isProtected;
        }

        public static bool TryLoadFromExe(string exePath, out Configuration config)
        {
            return TryLoadFromExe(exePath, null, out config);
        }

        public static bool TryLoadFromExe(string exePath, string passphrase, out Configuration config)
        {
            config = null;
            if (!ReadFooter(exePath, out long payloadLen, out bool isProtected))
            {
                return false;
            }

            try
            {
                byte[] payload = new byte[payloadLen];
                using (var fs = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    fs.Seek(-(FooterSize + payloadLen), SeekOrigin.End);
                    int readTotal = 0;
                    while (readTotal < payload.Length)
                    {
                        int r = fs.Read(payload, readTotal, payload.Length - readTotal);
                        if (r <= 0) return false;
                        readTotal += r;
                    }
                }

                byte[] plainBytes;
                if (isProtected)
                {
                    if (!TryDecryptWithPassphrase(payload, passphrase, out plainBytes))
                    {
                        return false;
                    }
                }
                else
                {
                    plainBytes = Transform(payload);
                }

                string json = Encoding.UTF8.GetString(plainBytes);
                config = JsonConvert.DeserializeObject<Configuration>(json, new JsonSerializerSettings
                {
                    ObjectCreationHandling = ObjectCreationHandling.Replace
                });

                if (config == null)
                {
                    return false;
                }

                config.firstRun = false;
                return true;
            }
            catch
            {
                config = null;
                return false;
            }
        }

        public static void GenerateConfiguredExe(string templateExePath, string jsonConfigPath, string outputExePath, string passphrase = null)
        {
            if (!File.Exists(templateExePath))
            {
                throw new FileNotFoundException("Template executable not found", templateExePath);
            }
            if (!File.Exists(jsonConfigPath))
            {
                throw new FileNotFoundException("Configuration file not found", jsonConfigPath);
            }

            string rawJson = File.ReadAllText(jsonConfigPath, Encoding.UTF8);
            var config = JsonConvert.DeserializeObject<Configuration>(rawJson, new JsonSerializerSettings
            {
                ObjectCreationHandling = ObjectCreationHandling.Replace
            });
            if (config == null || config.configs == null || config.configs.Count == 0)
            {
                throw new InvalidDataException("gui-config.json does not contain any valid server configuration.");
            }

            config.firstRun = false;
            string normalizedJson = JsonConvert.SerializeObject(config, Formatting.None);
            byte[] plainBytes = Encoding.UTF8.GetBytes(normalizedJson);

            bool usePassphrase = !string.IsNullOrEmpty(passphrase);
            byte[] payload = usePassphrase ? EncryptWithPassphrase(plainBytes, passphrase) : Transform(plainBytes);
            byte[] lengthBytes = BitConverter.GetBytes((long)payload.Length);
            byte[] magic = usePassphrase ? MagicProtected : MagicPlain;

            using (var src = new FileStream(templateExePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (var dst = new FileStream(outputExePath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                src.CopyTo(dst);
                dst.Write(payload, 0, payload.Length);
                dst.Write(lengthBytes, 0, lengthBytes.Length);
                dst.Write(magic, 0, magic.Length);
                dst.Flush();
            }
        }
    }
}
