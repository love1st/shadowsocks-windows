using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using NLog;
using Shadowsocks.Controller;
using Shadowsocks.Encryption.CircularBuffer;
using Shadowsocks.Encryption.Exception;

namespace Shadowsocks.Encryption.AEAD2022
{
    public class AEAD2022Encryptor : EncryptorBase
    {
        private static readonly Logger Logger = LogManager.GetCurrentClassLogger();

        private const string SUBKEY_CONTEXT = "shadowsocks 2022 session subkey";
        private const byte HEADER_TYPE_CLIENT_STREAM = 0;
        private const byte HEADER_TYPE_SERVER_STREAM = 1;
        private const byte HEADER_TYPE_CLIENT_PACKET = 0;
        private const byte HEADER_TYPE_SERVER_PACKET = 1;

        private const int TAG_LEN = 16;
        private const int NONCE_LEN = 12;
        private const int XCHACHA_NONCE_LEN = 24;
        private const int CHUNK_LEN_BYTES = 2;
        private const int MAX_PADDING_LEN = 900;
        private const int MAX_CHUNK_SIZE = 0xFFFF;
        private const int MAX_OUT_CHUNK_SIZE = 0x3FFF;
        private const long TIMESTAMP_TOLERANCE_SECONDS = 30;
        private const long UDP_SESSION_TIMEOUT_SECONDS = 60;

        private sealed class CipherSpec
        {
            public readonly int KeySize;
            public readonly int SaltSize;
            public readonly string InnerLibName;
            public readonly bool IsChaCha;

            public CipherSpec(int keySize, int saltSize, string innerLibName, bool isChaCha)
            {
                KeySize = keySize;
                SaltSize = saltSize;
                InnerLibName = innerLibName;
                IsChaCha = isChaCha;
            }
        }

        private static readonly Dictionary<string, CipherSpec> _ciphers = new Dictionary<string, CipherSpec>
        {
            {"2022-blake3-aes-128-gcm", new CipherSpec(16, 16, "aes-128-gcm", false)},
            {"2022-blake3-aes-256-gcm", new CipherSpec(32, 32, "aes-256-gcm", false)},
            {"2022-blake3-chacha20-poly1305", new CipherSpec(32, 32, "chacha20-poly1305", true)},
        };

        public static List<string> SupportedCiphers()
        {
            return new List<string>(_ciphers.Keys);
        }

        private readonly IAEAD2022Crypto _crypto;
        private readonly Func<long> _timestampProvider;
        private readonly CipherSpec _spec;
        private readonly byte[] _psk;

        // TCP state
        private readonly ByteCircularBuffer _encCircularBuffer = new ByteCircularBuffer(MAX_INPUT_SIZE * 4);
        private readonly ByteCircularBuffer _decCircularBuffer = new ByteCircularBuffer(MAX_INPUT_SIZE * 4);
        private readonly byte[] _encNonce = new byte[NONCE_LEN];
        private readonly byte[] _decNonce = new byte[NONCE_LEN];
        private byte[] _encryptSalt;
        private byte[] _decryptSalt;
        private IAEAD2022AeadContext _encryptCtx;
        private IAEAD2022AeadContext _decryptCtx;
        private bool _encryptSaltSent;
        private bool _decryptSaltReceived;
        private int _pendingChunkLen = -1;

        // UDP state
        private readonly object _udpSendLock = new object();
        private readonly object _udpRecvLock = new object();
        private byte[] _udpClientSessionId;
        private ulong _udpClientPacketId;
        private IAEAD2022AeadContext _udpClientEncryptCtx;
        private readonly List<UdpServerSession> _udpServerSessions = new List<UdpServerSession>();

        private sealed class UdpServerSession : IDisposable
        {
            public readonly byte[] SessionId;
            public readonly SlidingWindowFilter ReplayFilter = new SlidingWindowFilter();
            public IAEAD2022AeadContext DecryptCtx;
            public long LastSeenTimestamp;

            public UdpServerSession(byte[] sessionId, IAEAD2022AeadContext decryptCtx, long now)
            {
                SessionId = sessionId;
                DecryptCtx = decryptCtx;
                LastSeenTimestamp = now;
            }

            public void Dispose()
            {
                DecryptCtx?.Dispose();
                DecryptCtx = null;
            }
        }

        public AEAD2022Encryptor(string method, string password)
            : this(method, password, OpenSSLAEAD2022Crypto.Instance, null)
        {
        }

        public AEAD2022Encryptor(string method, string password, IAEAD2022Crypto crypto, Func<long> timestampProvider = null)
            : base(method, password)
        {
            if (string.IsNullOrEmpty(method))
            {
                throw new ArgumentException("method cannot be null or empty", nameof(method));
            }
            string lowerMethod = method.ToLowerInvariant();
            if (!_ciphers.TryGetValue(lowerMethod, out _spec))
            {
                throw new ArgumentException($"Unsupported AEAD-2022 cipher: {method}", nameof(method));
            }
            _crypto = crypto ?? throw new ArgumentNullException(nameof(crypto));
            _timestampProvider = timestampProvider ?? (() => DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            _psk = ParsePsk(password, _spec.KeySize);
        }

        private static byte[] ParsePsk(string password, int expectedKeyLen)
        {
            if (string.IsNullOrWhiteSpace(password))
            {
                throw new CryptoErrorException("Shadowsocks 2022 requires a base64-encoded pre-shared key");
            }
            byte[] key;
            try
            {
                key = Convert.FromBase64String(password.Trim());
            }
            catch (FormatException ex)
            {
                throw new CryptoErrorException($"Invalid base64 PSK for Shadowsocks 2022: {ex.Message}");
            }
            if (key.Length != expectedKeyLen)
            {
                throw new CryptoErrorException($"Invalid PSK length: expected {expectedKeyLen} bytes, got {key.Length} bytes");
            }
            return key;
        }

        private static byte[] DeriveSessionSubkey(byte[] psk, byte[] salt, int keyLen)
        {
            byte[] keyMaterial = new byte[psk.Length + salt.Length];
            Buffer.BlockCopy(psk, 0, keyMaterial, 0, psk.Length);
            Buffer.BlockCopy(salt, 0, keyMaterial, psk.Length, salt.Length);
            return Blake3.DeriveKey(SUBKEY_CONTEXT, keyMaterial, keyLen);
        }

        private static void IncrementNonceLE(byte[] nonce)
        {
            for (int i = 0; i < nonce.Length; i++)
            {
                if (++nonce[i] != 0)
                {
                    break;
                }
            }
        }

        private static void WriteUInt16BE(byte[] buf, int offset, ushort value)
        {
            buf[offset] = (byte)(value >> 8);
            buf[offset + 1] = (byte)(value & 0xFF);
        }

        private static ushort ReadUInt16BE(byte[] buf, int offset)
        {
            return (ushort)((buf[offset] << 8) | buf[offset + 1]);
        }

        private static void WriteUInt64BE(byte[] buf, int offset, ulong value)
        {
            buf[offset] = (byte)(value >> 56);
            buf[offset + 1] = (byte)(value >> 48);
            buf[offset + 2] = (byte)(value >> 40);
            buf[offset + 3] = (byte)(value >> 32);
            buf[offset + 4] = (byte)(value >> 24);
            buf[offset + 5] = (byte)(value >> 16);
            buf[offset + 6] = (byte)(value >> 8);
            buf[offset + 7] = (byte)(value & 0xFF);
        }

        private static ulong ReadUInt64BE(byte[] buf, int offset)
        {
            return ((ulong)buf[offset] << 56)
                | ((ulong)buf[offset + 1] << 48)
                | ((ulong)buf[offset + 2] << 40)
                | ((ulong)buf[offset + 3] << 32)
                | ((ulong)buf[offset + 4] << 24)
                | ((ulong)buf[offset + 5] << 16)
                | ((ulong)buf[offset + 6] << 8)
                | buf[offset + 7];
        }

        private static bool FixedTimeEquals(byte[] a, int aOffset, byte[] b, int bOffset, int length)
        {
            int diff = 0;
            for (int i = 0; i < length; i++)
            {
                diff |= a[aOffset + i] ^ b[bOffset + i];
            }
            return diff == 0;
        }

        private static int GetRandomInt(int minInclusive, int maxInclusive)
        {
            byte[] b = new byte[4];
            RandomNumberGenerator.Create().GetBytes(b);
            uint val = BitConverter.ToUInt32(b, 0);
            return minInclusive + (int)(val % (uint)(maxInclusive - minInclusive + 1));
        }

        private static void FillRandomBytes(byte[] buf, int offset, int count)
        {
            if (count <= 0) return;
            byte[] tmp = new byte[count];
            RNG.GetBytes(tmp, count);
            Buffer.BlockCopy(tmp, 0, buf, offset, count);
        }

        #region TCP

        public override void Encrypt(byte[] buf, int length, byte[] outbuf, out int outlength)
        {
            _encCircularBuffer.Put(buf, 0, length);
            outlength = 0;

            if (!_encryptSaltSent)
            {
                if (AddrBufLength <= 0 || _encCircularBuffer.Size < AddrBufLength)
                {
                    throw new CryptoErrorException("Invalid AddrBufLength for Shadowsocks 2022 request header");
                }

                _encryptSaltSent = true;
                _encryptSalt = new byte[_spec.SaltSize];
                RNG.GetBytes(_encryptSalt, _spec.SaltSize);

                byte[] subkey = DeriveSessionSubkey(_psk, _encryptSalt, _spec.KeySize);
                _encryptCtx = _crypto.CreateAeadContext(_spec.InnerLibName, subkey, true);

                byte[] addrBytes = _encCircularBuffer.Get(AddrBufLength);
                int remaining = _encCircularBuffer.Size;
                int paddingLen = remaining == 0 ? GetRandomInt(1, MAX_PADDING_LEN) : 0;
                int maxInitPayload = MAX_CHUNK_SIZE - AddrBufLength - 2 - paddingLen;
                int initPayloadLen = Math.Min(remaining, maxInitPayload);
                int varHeaderLen = AddrBufLength + 2 + paddingLen + initPayloadLen;

                // Salt
                Buffer.BlockCopy(_encryptSalt, 0, outbuf, 0, _spec.SaltSize);
                outlength = _spec.SaltSize;

                // Fixed-length request header: type(1B=0) + timestamp(8B u64be) + varHeaderLen(2B u16be)
                byte[] fixedHeader = new byte[11];
                fixedHeader[0] = HEADER_TYPE_CLIENT_STREAM;
                WriteUInt64BE(fixedHeader, 1, (ulong)_timestampProvider());
                WriteUInt16BE(fixedHeader, 9, (ushort)varHeaderLen);

                _encryptCtx.Encrypt(_encNonce, fixedHeader, 0, fixedHeader.Length, outbuf, outlength);
                IncrementNonceLE(_encNonce);
                outlength += fixedHeader.Length + TAG_LEN;

                // Variable-length request header: addr + paddingLen(2B) + padding + initialPayload
                byte[] varHeader = new byte[varHeaderLen];
                Buffer.BlockCopy(addrBytes, 0, varHeader, 0, AddrBufLength);
                WriteUInt16BE(varHeader, AddrBufLength, (ushort)paddingLen);
                if (paddingLen > 0)
                {
                    FillRandomBytes(varHeader, AddrBufLength + 2, paddingLen);
                }
                if (initPayloadLen > 0)
                {
                    byte[] initPayload = _encCircularBuffer.Get(initPayloadLen);
                    Buffer.BlockCopy(initPayload, 0, varHeader, AddrBufLength + 2 + paddingLen, initPayloadLen);
                }

                _encryptCtx.Encrypt(_encNonce, varHeader, 0, varHeaderLen, outbuf, outlength);
                IncrementNonceLE(_encNonce);
                outlength += varHeaderLen + TAG_LEN;
            }

            while (_encCircularBuffer.Size > 0)
            {
                int overhead = CHUNK_LEN_BYTES + TAG_LEN * 2;
                int availableOut = outbuf.Length - outlength - overhead;
                if (availableOut <= 0)
                {
                    return;
                }

                int chunkLen = Math.Min(_encCircularBuffer.Size, Math.Min(MAX_OUT_CHUNK_SIZE, availableOut));
                byte[] lenBuf = new byte[CHUNK_LEN_BYTES];
                WriteUInt16BE(lenBuf, 0, (ushort)chunkLen);

                _encryptCtx.Encrypt(_encNonce, lenBuf, 0, CHUNK_LEN_BYTES, outbuf, outlength);
                IncrementNonceLE(_encNonce);
                outlength += CHUNK_LEN_BYTES + TAG_LEN;

                byte[] payload = _encCircularBuffer.Get(chunkLen);
                _encryptCtx.Encrypt(_encNonce, payload, 0, chunkLen, outbuf, outlength);
                IncrementNonceLE(_encNonce);
                outlength += chunkLen + TAG_LEN;
            }
        }

        public override void Decrypt(byte[] buf, int length, byte[] outbuf, out int outlength)
        {
            _decCircularBuffer.Put(buf, 0, length);
            outlength = 0;

            if (!_decryptSaltReceived)
            {
                int fixedHeaderPlainLen = 11 + _spec.SaltSize;
                int requiredLen = _spec.SaltSize + fixedHeaderPlainLen + TAG_LEN;
                if (_decCircularBuffer.Size < requiredLen)
                {
                    return;
                }

                _decryptSaltReceived = true;
                _decryptSalt = _decCircularBuffer.Get(_spec.SaltSize);
                byte[] subkey = DeriveSessionSubkey(_psk, _decryptSalt, _spec.KeySize);
                _decryptCtx = _crypto.CreateAeadContext(_spec.InnerLibName, subkey, false);

                byte[] encHeader = _decCircularBuffer.Get(fixedHeaderPlainLen + TAG_LEN);
                byte[] plainHeader = new byte[fixedHeaderPlainLen];
                _decryptCtx.Decrypt(_decNonce, encHeader, 0, encHeader.Length, plainHeader, 0);
                IncrementNonceLE(_decNonce);

                if (plainHeader[0] != HEADER_TYPE_SERVER_STREAM)
                {
                    throw new CryptoErrorException($"Invalid response stream header type: {plainHeader[0]}");
                }

                long serverTimestamp = (long)ReadUInt64BE(plainHeader, 1);
                long now = _timestampProvider();
                if (Math.Abs(now - serverTimestamp) > TIMESTAMP_TOLERANCE_SECONDS)
                {
                    throw new CryptoErrorException($"Response timestamp out of window: server={serverTimestamp}, local={now}");
                }

                if (_encryptSalt == null || !FixedTimeEquals(plainHeader, 9, _encryptSalt, 0, _spec.SaltSize))
                {
                    throw new CryptoErrorException("Response header request salt mismatch");
                }

                // Response fixed-length header acts as the first length chunk.
                _pendingChunkLen = ReadUInt16BE(plainHeader, 9 + _spec.SaltSize);
            }

            while (_decCircularBuffer.Size > 0)
            {
                if (_pendingChunkLen < 0)
                {
                    if (_decCircularBuffer.Size < CHUNK_LEN_BYTES + TAG_LEN)
                    {
                        return;
                    }

                    byte[] encLen = _decCircularBuffer.Get(CHUNK_LEN_BYTES + TAG_LEN);
                    byte[] decLen = new byte[CHUNK_LEN_BYTES];
                    _decryptCtx.Decrypt(_decNonce, encLen, 0, encLen.Length, decLen, 0);
                    IncrementNonceLE(_decNonce);
                    _pendingChunkLen = ReadUInt16BE(decLen, 0);
                }

                if (_decCircularBuffer.Size < _pendingChunkLen + TAG_LEN)
                {
                    return;
                }

                if (outlength + _pendingChunkLen > outbuf.Length)
                {
                    if (outlength == 0)
                    {
                        throw new CryptoErrorException($"Decrypted chunk length {_pendingChunkLen} exceeds output buffer {outbuf.Length}");
                    }
                    return;
                }

                byte[] encChunk = _decCircularBuffer.Get(_pendingChunkLen + TAG_LEN);
                if (_pendingChunkLen > 0)
                {
                    _decryptCtx.Decrypt(_decNonce, encChunk, 0, encChunk.Length, outbuf, outlength);
                }
                else
                {
                    byte[] empty = Array.Empty<byte>();
                    _decryptCtx.Decrypt(_decNonce, encChunk, 0, encChunk.Length, empty, 0);
                }
                IncrementNonceLE(_decNonce);

                outlength += _pendingChunkLen;
                _pendingChunkLen = -1;
            }
        }

        #endregion

        #region UDP

        private void EnsureClientUdpSession()
        {
            if (_udpClientSessionId == null)
            {
                _udpClientSessionId = new byte[8];
                RNG.GetBytes(_udpClientSessionId, 8);
                _udpClientPacketId = 0;
                if (!_spec.IsChaCha)
                {
                    byte[] subkey = DeriveSessionSubkey(_psk, _udpClientSessionId, _spec.KeySize);
                    _udpClientEncryptCtx = _crypto.CreateAeadContext(_spec.InnerLibName, subkey, true);
                }
            }
        }

        public override void EncryptUDP(byte[] buf, int length, byte[] outbuf, out int outlength)
        {
            lock (_udpSendLock)
            {
                EnsureClientUdpSession();
                ulong packetId = _udpClientPacketId++;
                ulong timestamp = (ulong)_timestampProvider();

                if (_spec.IsChaCha)
                {
                    // ChaCha20 UDP: 24B random nonce + XChaCha20-Poly1305(PSK, nonce, body)
                    // body: clientSessionId(8B) + clientPacketId(8B) + type(1B=0) + timestamp(8B) + padLen(2B=0) + payload
                    byte[] nonce = new byte[XCHACHA_NONCE_LEN];
                    RNG.GetBytes(nonce, XCHACHA_NONCE_LEN);
                    Buffer.BlockCopy(nonce, 0, outbuf, 0, XCHACHA_NONCE_LEN);

                    int bodyLen = 8 + 8 + 1 + 8 + 2 + length;
                    byte[] body = new byte[bodyLen];
                    Buffer.BlockCopy(_udpClientSessionId, 0, body, 0, 8);
                    WriteUInt64BE(body, 8, packetId);
                    body[16] = HEADER_TYPE_CLIENT_PACKET;
                    WriteUInt64BE(body, 17, timestamp);
                    WriteUInt16BE(body, 25, 0);
                    Buffer.BlockCopy(buf, 0, body, 27, length);

                    _crypto.EncryptXChaCha20Poly1305(_psk, nonce, body, 0, bodyLen, outbuf, XCHACHA_NONCE_LEN);
                    outlength = XCHACHA_NONCE_LEN + bodyLen + TAG_LEN;
                }
                else
                {
                    // AES-GCM UDP: AES_ECB(PSK, sepHeader[16]) + AES_GCM(subkey, sepHeader[4..16], mainHeader + payload)
                    byte[] sepHeader = new byte[16];
                    Buffer.BlockCopy(_udpClientSessionId, 0, sepHeader, 0, 8);
                    WriteUInt64BE(sepHeader, 8, packetId);

                    byte[] nonce = new byte[NONCE_LEN];
                    Buffer.BlockCopy(sepHeader, 4, nonce, 0, NONCE_LEN);

                    _crypto.EncryptAesEcbBlock(_psk, sepHeader, 0, outbuf, 0);

                    int bodyLen = 1 + 8 + 2 + length;
                    byte[] body = new byte[bodyLen];
                    body[0] = HEADER_TYPE_CLIENT_PACKET;
                    WriteUInt64BE(body, 1, timestamp);
                    WriteUInt16BE(body, 9, 0);
                    Buffer.BlockCopy(buf, 0, body, 11, length);

                    _udpClientEncryptCtx.Encrypt(nonce, body, 0, bodyLen, outbuf, 16);
                    outlength = 16 + bodyLen + TAG_LEN;
                }
            }
        }

        private UdpServerSession FindOrCreateServerSession(byte[] serverSessionId, long now, out bool isNew)
        {
            // Prune expired sessions older than 60s
            for (int i = _udpServerSessions.Count - 1; i >= 0; i--)
            {
                if (now - _udpServerSessions[i].LastSeenTimestamp > UDP_SESSION_TIMEOUT_SECONDS)
                {
                    _udpServerSessions[i].Dispose();
                    _udpServerSessions.RemoveAt(i);
                }
            }

            foreach (var session in _udpServerSessions)
            {
                if (FixedTimeEquals(session.SessionId, 0, serverSessionId, 0, 8))
                {
                    isNew = false;
                    return session;
                }
            }

            IAEAD2022AeadContext ctx = null;
            if (!_spec.IsChaCha)
            {
                byte[] subkey = DeriveSessionSubkey(_psk, serverSessionId, _spec.KeySize);
                ctx = _crypto.CreateAeadContext(_spec.InnerLibName, subkey, false);
            }
            var created = new UdpServerSession((byte[])serverSessionId.Clone(), ctx, now);
            isNew = true;
            return created;
        }

        public override void DecryptUDP(byte[] buf, int length, byte[] outbuf, out int outlength)
        {
            lock (_udpRecvLock)
            {
                long now = _timestampProvider();

                if (_spec.IsChaCha)
                {
                    const int minLen = XCHACHA_NONCE_LEN + TAG_LEN + 8 + 8 + 1 + 8 + 8 + 2;
                    if (length < minLen)
                    {
                        throw new CryptoErrorException("UDP packet too short for 2022-blake3-chacha20-poly1305");
                    }

                    byte[] nonce = new byte[XCHACHA_NONCE_LEN];
                    Buffer.BlockCopy(buf, 0, nonce, 0, XCHACHA_NONCE_LEN);

                    int bodyLen = length - XCHACHA_NONCE_LEN - TAG_LEN;
                    byte[] body = new byte[bodyLen];
                    _crypto.DecryptXChaCha20Poly1305(_psk, nonce, buf, XCHACHA_NONCE_LEN, length - XCHACHA_NONCE_LEN, body, 0);

                    byte[] serverSessionId = new byte[8];
                    Buffer.BlockCopy(body, 0, serverSessionId, 0, 8);
                    ulong serverPacketId = ReadUInt64BE(body, 8);
                    byte type = body[16];
                    long timestamp = (long)ReadUInt64BE(body, 17);
                    // body[25..33] = clientSessionId
                    ushort paddingLen = ReadUInt16BE(body, 33);

                    if (type != HEADER_TYPE_SERVER_PACKET)
                    {
                        throw new CryptoErrorException($"Invalid UDP server packet type: {type}");
                    }
                    if (Math.Abs(now - timestamp) > TIMESTAMP_TOLERANCE_SECONDS)
                    {
                        throw new CryptoErrorException($"UDP packet timestamp out of window: {timestamp} vs {now}");
                    }
                    if (_udpClientSessionId == null || !FixedTimeEquals(body, 25, _udpClientSessionId, 0, 8))
                    {
                        throw new CryptoErrorException("UDP packet client session ID mismatch");
                    }
                    int headerEnd = 35 + paddingLen;
                    if (headerEnd > bodyLen)
                    {
                        throw new CryptoErrorException("UDP packet padding exceeds body length");
                    }

                    var session = FindOrCreateServerSession(serverSessionId, now, out bool isNew);
                    if (!session.ReplayFilter.Check(serverPacketId))
                    {
                        throw new CryptoErrorException("UDP packet replay detected");
                    }
                    session.ReplayFilter.Mark(serverPacketId);
                    session.LastSeenTimestamp = now;
                    if (isNew)
                    {
                        _udpServerSessions.Add(session);
                    }

                    outlength = bodyLen - headerEnd;
                    Buffer.BlockCopy(body, headerEnd, outbuf, 0, outlength);
                }
                else
                {
                    const int minLen = 16 + TAG_LEN + 1 + 8 + 8 + 2;
                    if (length < minLen)
                    {
                        throw new CryptoErrorException("UDP packet too short for 2022-blake3-aes-gcm");
                    }

                    byte[] sepHeader = new byte[16];
                    _crypto.DecryptAesEcbBlock(_psk, buf, 0, sepHeader, 0);

                    byte[] serverSessionId = new byte[8];
                    Buffer.BlockCopy(sepHeader, 0, serverSessionId, 0, 8);
                    ulong serverPacketId = ReadUInt64BE(sepHeader, 8);

                    var session = FindOrCreateServerSession(serverSessionId, now, out bool isNew);
                    if (!session.ReplayFilter.Check(serverPacketId))
                    {
                        if (isNew) session.Dispose();
                        throw new CryptoErrorException("UDP packet replay detected");
                    }

                    byte[] nonce = new byte[NONCE_LEN];
                    Buffer.BlockCopy(sepHeader, 4, nonce, 0, NONCE_LEN);

                    int bodyLen = length - 16 - TAG_LEN;
                    byte[] body = new byte[bodyLen];
                    try
                    {
                        session.DecryptCtx.Decrypt(nonce, buf, 16, length - 16, body, 0);
                    }
                    catch
                    {
                        if (isNew) session.Dispose();
                        throw;
                    }

                    byte type = body[0];
                    long timestamp = (long)ReadUInt64BE(body, 1);
                    // body[9..17] = clientSessionId
                    ushort paddingLen = ReadUInt16BE(body, 17);

                    if (type != HEADER_TYPE_SERVER_PACKET)
                    {
                        if (isNew) session.Dispose();
                        throw new CryptoErrorException($"Invalid UDP server packet type: {type}");
                    }
                    if (Math.Abs(now - timestamp) > TIMESTAMP_TOLERANCE_SECONDS)
                    {
                        if (isNew) session.Dispose();
                        throw new CryptoErrorException($"UDP packet timestamp out of window: {timestamp} vs {now}");
                    }
                    if (_udpClientSessionId == null || !FixedTimeEquals(body, 9, _udpClientSessionId, 0, 8))
                    {
                        if (isNew) session.Dispose();
                        throw new CryptoErrorException("UDP packet client session ID mismatch");
                    }
                    int headerEnd = 19 + paddingLen;
                    if (headerEnd > bodyLen)
                    {
                        if (isNew) session.Dispose();
                        throw new CryptoErrorException("UDP packet padding exceeds body length");
                    }

                    session.ReplayFilter.Mark(serverPacketId);
                    session.LastSeenTimestamp = now;
                    if (isNew)
                    {
                        _udpServerSessions.Add(session);
                    }

                    outlength = bodyLen - headerEnd;
                    Buffer.BlockCopy(body, headerEnd, outbuf, 0, outlength);
                }
            }
        }

        #endregion

        #region IDisposable

        private bool _disposed;
        private readonly object _disposeLock = new object();

        public override void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        ~AEAD2022Encryptor()
        {
            Dispose(false);
        }

        protected virtual void Dispose(bool disposing)
        {
            lock (_disposeLock)
            {
                if (_disposed) return;
                _disposed = true;
            }

            _encryptCtx?.Dispose();
            _encryptCtx = null;
            _decryptCtx?.Dispose();
            _decryptCtx = null;
            _udpClientEncryptCtx?.Dispose();
            _udpClientEncryptCtx = null;
            foreach (var session in _udpServerSessions)
            {
                session.Dispose();
            }
            _udpServerSessions.Clear();
        }

        #endregion
    }
}
