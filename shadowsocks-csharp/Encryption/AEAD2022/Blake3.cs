using System;
using System.Text;

namespace Shadowsocks.Encryption.AEAD2022
{
    /// <summary>
    /// Pure C# implementation of BLAKE3 hash and key derivation (derive_key mode).
    /// </summary>
    public static class Blake3
    {
        private const int OUT_LEN = 32;
        private const int KEY_LEN = 32;
        private const int BLOCK_LEN = 64;
        private const int CHUNK_LEN = 1024;

        private const uint CHUNK_START = 1 << 0;
        private const uint CHUNK_END = 1 << 1;
        private const uint PARENT = 1 << 2;
        private const uint ROOT = 1 << 3;
        private const uint KEYED_HASH = 1 << 4;
        private const uint DERIVE_KEY_CONTEXT = 1 << 5;
        private const uint DERIVE_KEY_MATERIAL = 1 << 6;

        private static readonly uint[] IV =
        {
            0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
            0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
        };

        private static readonly int[] MSG_PERMUTATION =
        {
            2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
        };

        public static byte[] Hash(byte[] input, int outputLength = OUT_LEN)
        {
            var hasher = new Hasher(IV, 0);
            hasher.Update(input, 0, input.Length);
            return hasher.Finalize(outputLength);
        }

        public static byte[] DeriveKey(string context, byte[] keyMaterial, int outputLength = OUT_LEN)
        {
            byte[] contextBytes = Encoding.UTF8.GetBytes(context);
            var contextHasher = new Hasher(IV, DERIVE_KEY_CONTEXT);
            contextHasher.Update(contextBytes, 0, contextBytes.Length);
            byte[] contextKey = contextHasher.Finalize(KEY_LEN);

            uint[] contextKeyWords = new uint[8];
            BytesToWords(contextKey, 0, contextKeyWords, 8);

            var materialHasher = new Hasher(contextKeyWords, DERIVE_KEY_MATERIAL);
            materialHasher.Update(keyMaterial, 0, keyMaterial.Length);
            return materialHasher.Finalize(outputLength);
        }

        private static uint RotateRight(uint x, int n) => (x >> n) | (x << (32 - n));

        private static void G(uint[] state, int a, int b, int c, int d, uint mx, uint my)
        {
            state[a] = state[a] + state[b] + mx;
            state[d] = RotateRight(state[d] ^ state[a], 16);
            state[c] = state[c] + state[d];
            state[b] = RotateRight(state[b] ^ state[c], 12);
            state[a] = state[a] + state[b] + my;
            state[d] = RotateRight(state[d] ^ state[a], 8);
            state[c] = state[c] + state[d];
            state[b] = RotateRight(state[b] ^ state[c], 7);
        }

        private static void Round(uint[] state, uint[] m)
        {
            // Mix the columns.
            G(state, 0, 4, 8, 12, m[0], m[1]);
            G(state, 1, 5, 9, 13, m[2], m[3]);
            G(state, 2, 6, 10, 14, m[4], m[5]);
            G(state, 3, 7, 11, 15, m[6], m[7]);
            // Mix the diagonals.
            G(state, 0, 5, 10, 15, m[8], m[9]);
            G(state, 1, 6, 11, 12, m[10], m[11]);
            G(state, 2, 7, 8, 13, m[12], m[13]);
            G(state, 3, 4, 9, 14, m[14], m[15]);
        }

        private static void Permute(uint[] m)
        {
            uint[] permuted = new uint[16];
            for (int i = 0; i < 16; i++)
            {
                permuted[i] = m[MSG_PERMUTATION[i]];
            }
            Array.Copy(permuted, m, 16);
        }

        private static void Compress(
            uint[] chainingValue,
            uint[] blockWords,
            ulong counter,
            uint blockLen,
            uint flags,
            uint[] stateOut)
        {
            uint[] m = new uint[16];
            Array.Copy(blockWords, m, 16);

            stateOut[0] = chainingValue[0];
            stateOut[1] = chainingValue[1];
            stateOut[2] = chainingValue[2];
            stateOut[3] = chainingValue[3];
            stateOut[4] = chainingValue[4];
            stateOut[5] = chainingValue[5];
            stateOut[6] = chainingValue[6];
            stateOut[7] = chainingValue[7];
            stateOut[8] = IV[0];
            stateOut[9] = IV[1];
            stateOut[10] = IV[2];
            stateOut[11] = IV[3];
            stateOut[12] = (uint)counter;
            stateOut[13] = (uint)(counter >> 32);
            stateOut[14] = blockLen;
            stateOut[15] = flags;

            Round(stateOut, m);
            Permute(m);
            Round(stateOut, m);
            Permute(m);
            Round(stateOut, m);
            Permute(m);
            Round(stateOut, m);
            Permute(m);
            Round(stateOut, m);
            Permute(m);
            Round(stateOut, m);
            Permute(m);
            Round(stateOut, m);

            for (int i = 0; i < 8; i++)
            {
                stateOut[i] ^= stateOut[i + 8];
                stateOut[i + 8] ^= chainingValue[i];
            }
        }

        private static void BytesToWords(byte[] bytes, int offset, uint[] words, int wordCount)
        {
            for (int i = 0; i < wordCount; i++)
            {
                int idx = offset + i * 4;
                words[i] = (uint)bytes[idx]
                    | ((uint)bytes[idx + 1] << 8)
                    | ((uint)bytes[idx + 2] << 16)
                    | ((uint)bytes[idx + 3] << 24);
            }
        }

        private static void WordsToBytes(uint[] words, int wordCount, byte[] output, int offset, int byteCount)
        {
            for (int i = 0; i < byteCount; i++)
            {
                uint w = words[i >> 2];
                output[offset + i] = (byte)(w >> ((i & 3) * 8));
            }
        }

        private struct Output
        {
            public uint[] InputChainingValue;
            public uint[] BlockWords;
            public ulong Counter;
            public uint BlockLen;
            public uint Flags;

            public uint[] ChainingValue()
            {
                uint[] state = new uint[16];
                Compress(InputChainingValue, BlockWords, Counter, BlockLen, Flags, state);
                uint[] cv = new uint[8];
                Array.Copy(state, cv, 8);
                return cv;
            }

            public void RootOutputBytes(byte[] outSlice, int outLen)
            {
                ulong outputBlockCounter = 0;
                int offset = 0;
                uint[] state = new uint[16];
                while (offset < outLen)
                {
                    Compress(InputChainingValue, BlockWords, outputBlockCounter, BlockLen, Flags | ROOT, state);
                    int take = Math.Min(BLOCK_LEN, outLen - offset);
                    WordsToBytes(state, 16, outSlice, offset, take);
                    offset += take;
                    outputBlockCounter++;
                }
            }
        }

        private sealed class ChunkState
        {
            private readonly uint[] _chainingValue;
            private readonly ulong _chunkCounter;
            private readonly byte[] _block = new byte[BLOCK_LEN];
            private int _blockLen;
            private int _blocksCompressed;
            private readonly uint _flags;

            public ChunkState(uint[] keyWords, ulong chunkCounter, uint flags)
            {
                _chainingValue = new uint[8];
                Array.Copy(keyWords, _chainingValue, 8);
                _chunkCounter = chunkCounter;
                _flags = flags;
            }

            public int Len => BLOCK_LEN * _blocksCompressed + _blockLen;

            private uint StartFlag => _blocksCompressed == 0 ? CHUNK_START : 0;

            public void Update(byte[] input, ref int offset, ref int remaining)
            {
                while (remaining > 0)
                {
                    if (_blockLen == BLOCK_LEN)
                    {
                        uint[] blockWords = new uint[16];
                        BytesToWords(_block, 0, blockWords, 16);
                        uint[] state = new uint[16];
                        Compress(_chainingValue, blockWords, _chunkCounter, BLOCK_LEN, _flags | StartFlag, state);
                        Array.Copy(state, _chainingValue, 8);
                        _blocksCompressed++;
                        Array.Clear(_block, 0, BLOCK_LEN);
                        _blockLen = 0;
                    }

                    int want = BLOCK_LEN - _blockLen;
                    int take = Math.Min(want, remaining);
                    Array.Copy(input, offset, _block, _blockLen, take);
                    _blockLen += take;
                    offset += take;
                    remaining -= take;

                    if (Len == CHUNK_LEN)
                    {
                        return;
                    }
                }
            }

            public Output ToOutput()
            {
                uint[] blockWords = new uint[16];
                BytesToWords(_block, 0, blockWords, 16);
                return new Output
                {
                    InputChainingValue = (uint[])_chainingValue.Clone(),
                    BlockWords = blockWords,
                    Counter = _chunkCounter,
                    BlockLen = (uint)_blockLen,
                    Flags = _flags | StartFlag | CHUNK_END
                };
            }
        }

        private sealed class Hasher
        {
            private readonly uint[] _keyWords;
            private readonly uint _flags;
            private ChunkState _chunkState;
            private readonly uint[][] _cvStack = new uint[54][];
            private int _cvStackLen;

            public Hasher(uint[] keyWords, uint flags)
            {
                _keyWords = (uint[])keyWords.Clone();
                _flags = flags;
                _chunkState = new ChunkState(_keyWords, 0, _flags);
            }

            private void PushStack(uint[] cv)
            {
                _cvStack[_cvStackLen++] = cv;
            }

            private uint[] PopStack()
            {
                return _cvStack[--_cvStackLen];
            }

            private Output ParentOutput(uint[] leftChildCv, uint[] rightChildCv)
            {
                uint[] blockWords = new uint[16];
                Array.Copy(leftChildCv, 0, blockWords, 0, 8);
                Array.Copy(rightChildCv, 0, blockWords, 8, 8);
                return new Output
                {
                    InputChainingValue = (uint[])_keyWords.Clone(),
                    BlockWords = blockWords,
                    Counter = 0,
                    BlockLen = BLOCK_LEN,
                    Flags = PARENT | _flags
                };
            }

            private uint[] ParentCv(uint[] leftChildCv, uint[] rightChildCv)
            {
                return ParentOutput(leftChildCv, rightChildCv).ChainingValue();
            }

            private void AddChunkChainingValue(uint[] newCv, ulong totalChunks)
            {
                while ((totalChunks & 1) == 0)
                {
                    newCv = ParentCv(PopStack(), newCv);
                    totalChunks >>= 1;
                }
                PushStack(newCv);
            }

            public void Update(byte[] input, int offset, int length)
            {
                int remaining = length;
                while (remaining > 0)
                {
                    if (_chunkState.Len == CHUNK_LEN)
                    {
                        uint[] chunkCv = _chunkState.ToOutput().ChainingValue();
                        ulong totalChunks = _chunkStateCountNext();
                        AddChunkChainingValue(chunkCv, totalChunks);
                        _chunkState = new ChunkState(_keyWords, totalChunks, _flags);
                    }

                    int want = CHUNK_LEN - _chunkState.Len;
                    int take = Math.Min(want, remaining);
                    int subRem = take;
                    _chunkState.Update(input, ref offset, ref subRem);
                    remaining -= take;
                }
            }

            private ulong _chunkStateCountNext()
            {
                // Number of chunks completed so far is tracked by stack popcount + 1
                // Actually chunkCounter + 1 is simpler; let's compute from _cvStackLen?
                // Wait: totalChunks = previous chunkCounter + 1.
                // Let's track _chunksCompleted explicitly.
                _chunksCompleted++;
                return _chunksCompleted;
            }

            private ulong _chunksCompleted;

            public byte[] Finalize(int outputLength)
            {
                Output output = _chunkState.ToOutput();
                int parentNodesRemaining = _cvStackLen;
                while (parentNodesRemaining > 0)
                {
                    parentNodesRemaining--;
                    output = ParentOutput(_cvStack[parentNodesRemaining], output.ChainingValue());
                }
                byte[] result = new byte[outputLength];
                output.RootOutputBytes(result, outputLength);
                return result;
            }
        }
    }
}
