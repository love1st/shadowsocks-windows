using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Newtonsoft.Json;

namespace Shadowsocks.Model
{
    /// <summary>
    /// Reads and writes an embedded Configuration appended as a PE overlay at the end of Shadowsocks.exe.
    /// Format: [XOR-obfuscated UTF-8 JSON (N bytes)] [Int64 LE N (8 bytes)] [Magic "SS2022CF" (8 bytes)]
    /// </summary>
    public static class OverlayConfig
    {
        private static readonly byte[] Magic = Encoding.ASCII.GetBytes("SS2022CF");
        private const int FooterSize = 16; // 8-byte length + 8-byte magic

        private static byte[] DeriveMask(int length)
        {
            byte[] key;
            using (var sha = SHA256.Create())
            {
                key = sha.ComputeHash(Magic);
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

        public static bool HasEmbeddedOverlay(string exePath)
        {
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

                    for (int i = 0; i < Magic.Length; i++)
                    {
                        if (footer[8 + i] != Magic[i])
                        {
                            return false;
                        }
                    }

                    long payloadLen = BitConverter.ToInt64(footer, 0);
                    return payloadLen > 0 && payloadLen <= fs.Length - FooterSize;
                }
            }
            catch
            {
                return false;
            }
        }

        public static bool TryLoadFromExe(string exePath, out Configuration config)
        {
            config = null;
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

                    for (int i = 0; i < Magic.Length; i++)
                    {
                        if (footer[8 + i] != Magic[i])
                        {
                            return false;
                        }
                    }

                    long payloadLen = BitConverter.ToInt64(footer, 0);
                    if (payloadLen <= 0 || payloadLen > fs.Length - FooterSize)
                    {
                        return false;
                    }

                    fs.Seek(-(FooterSize + payloadLen), SeekOrigin.End);
                    byte[] obfuscated = new byte[payloadLen];
                    int readTotal = 0;
                    while (readTotal < obfuscated.Length)
                    {
                        int r = fs.Read(obfuscated, readTotal, obfuscated.Length - readTotal);
                        if (r <= 0) return false;
                        readTotal += r;
                    }

                    byte[] plainBytes = Transform(obfuscated);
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
            }
            catch
            {
                config = null;
                return false;
            }
        }

        public static void GenerateConfiguredExe(string templateExePath, string jsonConfigPath, string outputExePath)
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
            byte[] obfuscated = Transform(plainBytes);
            byte[] lengthBytes = BitConverter.GetBytes((long)obfuscated.Length);

            using (var src = new FileStream(templateExePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (var dst = new FileStream(outputExePath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                src.CopyTo(dst);
                dst.Write(obfuscated, 0, obfuscated.Length);
                dst.Write(lengthBytes, 0, lengthBytes.Length);
                dst.Write(Magic, 0, Magic.Length);
                dst.Flush();
            }
        }
    }
}
