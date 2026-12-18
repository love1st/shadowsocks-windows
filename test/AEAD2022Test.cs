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
    }
}
