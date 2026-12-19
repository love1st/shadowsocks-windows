using System;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Shadowsocks.Encryption;
using Shadowsocks.Encryption.AEAD2022;
using Shadowsocks.Encryption.Exception;
using Shadowsocks.Model;

namespace Shadowsocks.Test
{
    [TestClass]
    public class AEAD2022Test
    {
        [TestMethod]
        public void TestBlake3Vectors()
        {
            Assert.AreEqual(
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
                BitConverter.ToString(Blake3.Hash(Array.Empty<byte>())).Replace("-", "").ToLowerInvariant());

            Assert.AreEqual(
                "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
                BitConverter.ToString(Blake3.Hash(Encoding.ASCII.GetBytes("abc"))).Replace("-", "").ToLowerInvariant());

            byte[] input1025 = new byte[1025];
            for (int i = 0; i < input1025.Length; i++)
            {
                input1025[i] = (byte)(i % 251);
            }
            Assert.AreEqual(
                "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
                BitConverter.ToString(Blake3.Hash(input1025)).Replace("-", "").ToLowerInvariant());
        }

        [TestMethod]
        public void TestSlidingWindowFilter()
        {
            var filter = new SlidingWindowFilter();
            Assert.IsTrue(filter.Check(0));
            Assert.IsTrue(filter.Check(0));
            filter.Mark(0);
            Assert.IsFalse(filter.Check(0));
            Assert.IsTrue(filter.Check(5));
            filter.Mark(5);
            Assert.IsTrue(filter.Check(3));
            filter.Mark(3);
            Assert.IsFalse(filter.Check(3));
            filter.Mark(3000);
            Assert.IsFalse(filter.Check(0));
            Assert.IsTrue(filter.Check(2999));
        }

        [TestMethod]
        public void TestParseSip022Url()
        {
            string url = "ss://2022-blake3-aes-128-gcm:SltovJBRjzfjux%2FH%2BsIZdA%3D%3D@example.com:8388#SS2022";
            Server server = Server.ParseURL(url);
            Assert.IsNotNull(server);
            Assert.AreEqual("2022-blake3-aes-128-gcm", server.method);
            Assert.AreEqual("SltovJBRjzfjux/H+sIZdA==", server.password);
            Assert.AreEqual("example.com", server.server);
            Assert.AreEqual(8388, server.server_port);
            Assert.AreEqual("SS2022", server.remarks);
        }

        [TestMethod]
        public void TestEncryptorFactoryRegistration()
        {
            string valid16 = Convert.ToBase64String(new byte[16]);
            string valid32 = Convert.ToBase64String(new byte[32]);

            using (var e1 = EncryptorFactory.GetEncryptor("2022-blake3-aes-128-gcm", valid16))
            using (var e2 = EncryptorFactory.GetEncryptor("2022-blake3-aes-256-gcm", valid32))
            using (var e3 = EncryptorFactory.GetEncryptor("2022-blake3-chacha20-poly1305", valid32))
            {
                Assert.IsInstanceOfType(e1, typeof(AEAD2022Encryptor));
                Assert.IsInstanceOfType(e2, typeof(AEAD2022Encryptor));
                Assert.IsInstanceOfType(e3, typeof(AEAD2022Encryptor));
            }
        }

        [TestMethod]
        public void TestOverlayConfigPackAndLoad()
        {
            string tempDir = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "ss_overlay_test_" + Guid.NewGuid().ToString("N"));
            System.IO.Directory.CreateDirectory(tempDir);
            try
            {
                string templateExe = System.IO.Path.Combine(tempDir, "template.exe");
                string jsonPath = System.IO.Path.Combine(tempDir, "gui-config.json");
                string outputExe = System.IO.Path.Combine(tempDir, "packed.exe");

                System.IO.File.WriteAllBytes(templateExe, new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x01, 0x02, 0x03, 0x04 });
                System.IO.File.WriteAllText(jsonPath, @"{
                  ""configs"": [
                    {
                      ""server"": ""1.2.3.4"",
                      ""server_port"": 8388,
                      ""password"": ""SltovJBRjzfjux/H+sIZdA=="",
                      ""method"": ""2022-blake3-aes-128-gcm""
                    }
                  ],
                  ""localPort"": 1080,
                  ""firstRun"": true
                }", Encoding.UTF8);

                Assert.IsFalse(OverlayConfig.HasEmbeddedOverlay(templateExe));
                OverlayConfig.GenerateConfiguredExe(templateExe, jsonPath, outputExe);
                Assert.IsTrue(OverlayConfig.HasEmbeddedOverlay(outputExe));

                Assert.IsTrue(OverlayConfig.TryLoadFromExe(outputExe, out Configuration loaded));
                Assert.IsNotNull(loaded);
                Assert.IsFalse(loaded.firstRun);
                Assert.AreEqual(1080, loaded.localPort);
                Assert.AreEqual(1, loaded.configs.Count);
                Assert.AreEqual("1.2.3.4", loaded.configs[0].server);
                Assert.AreEqual(8388, loaded.configs[0].server_port);
                Assert.AreEqual("2022-blake3-aes-128-gcm", loaded.configs[0].method);
                Assert.AreEqual("SltovJBRjzfjux/H+sIZdA==", loaded.configs[0].password);
            }
            finally
            {
                System.IO.Directory.Delete(tempDir, true);
            }
        }

        [TestMethod]
        public void TestOverlayConfigPassphraseProtection()
        {
            string tempDir = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "ss_overlay_pw_test_" + Guid.NewGuid().ToString("N"));
            System.IO.Directory.CreateDirectory(tempDir);
            try
            {
                string templateExe = System.IO.Path.Combine(tempDir, "template.exe");
                string jsonPath = System.IO.Path.Combine(tempDir, "gui-config.json");
                string outputExe = System.IO.Path.Combine(tempDir, "packed_pw.exe");

                System.IO.File.WriteAllBytes(templateExe, new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x01, 0x02, 0x03, 0x04 });
                System.IO.File.WriteAllText(jsonPath, @"{
                  ""configs"": [
                    {
                      ""server"": ""9.8.7.6"",
                      ""server_port"": 9443,
                      ""password"": ""SltovJBRjzfjux/H+sIZdA=="",
                      ""method"": ""2022-blake3-aes-128-gcm""
                    }
                  ],
                  ""localPort"": 1088
                }", Encoding.UTF8);

                OverlayConfig.GenerateConfiguredExe(templateExe, jsonPath, outputExe, "my-secret-pass");
                Assert.IsTrue(OverlayConfig.HasEmbeddedOverlay(outputExe));
                Assert.IsTrue(OverlayConfig.HasPassphraseProtectedOverlay(outputExe));

                // Without passphrase or wrong passphrase must fail
                Assert.IsFalse(OverlayConfig.TryLoadFromExe(outputExe, out _));
                Assert.IsFalse(OverlayConfig.TryLoadFromExe(outputExe, "wrong-pass", out _));

                // Correct passphrase must succeed
                Assert.IsTrue(OverlayConfig.TryLoadFromExe(outputExe, "my-secret-pass", out Configuration loaded));
                Assert.IsNotNull(loaded);
                Assert.AreEqual(1088, loaded.localPort);
                Assert.AreEqual("9.8.7.6", loaded.configs[0].server);
                Assert.AreEqual(9443, loaded.configs[0].server_port);
            }
            finally
            {
                System.IO.Directory.Delete(tempDir, true);
            }
        }
    }
}
