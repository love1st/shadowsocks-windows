using System;

namespace Shadowsocks.Encryption.AEAD2022
{
    /// <summary>
    /// WireGuard-style sliding window replay protection filter for 64-bit packet IDs.
    /// </summary>
    public sealed class SlidingWindowFilter
    {
        private const int BACKTRACK_WORDS = 32; // 32 * 64 = 2048 packets window
        private const ulong WORD_BITS = 64;
        private const ulong WINDOW_SIZE = (ulong)BACKTRACK_WORDS * WORD_BITS;

        private readonly ulong[] _bitmap = new ulong[BACKTRACK_WORDS];
        private ulong _lastSeq;
        private bool _hasSeen;

        /// <summary>
        /// Checks whether <paramref name="packetId"/> is acceptable (not duplicate and not too old)
        /// without mutating the filter state.
        /// </summary>
        public bool Check(ulong packetId)
        {
            if (!_hasSeen)
            {
                return true;
            }

            if (packetId > _lastSeq)
            {
                return true;
            }

            ulong diff = _lastSeq - packetId;
            if (diff >= WINDOW_SIZE)
            {
                return false;
            }

            int wordIndex = (int)((packetId / WORD_BITS) % BACKTRACK_WORDS);
            int bitIndex = (int)(packetId % WORD_BITS);
            return (_bitmap[wordIndex] & (1UL << bitIndex)) == 0;
        }

        /// <summary>
        /// Marks <paramref name="packetId"/> as seen after full packet/header validation succeeds.
        /// </summary>
        public void Mark(ulong packetId)
        {
            if (!_hasSeen)
            {
                _hasSeen = true;
                _lastSeq = packetId;
                Array.Clear(_bitmap, 0, BACKTRACK_WORDS);
                int firstWord = (int)((packetId / WORD_BITS) % BACKTRACK_WORDS);
                int firstBit = (int)(packetId % WORD_BITS);
                _bitmap[firstWord] = 1UL << firstBit;
                return;
            }

            if (packetId > _lastSeq)
            {
                ulong currentWordSeq = _lastSeq / WORD_BITS;
                ulong newWordSeq = packetId / WORD_BITS;
                ulong wordDiff = newWordSeq - currentWordSeq;

                if (wordDiff >= (ulong)BACKTRACK_WORDS)
                {
                    Array.Clear(_bitmap, 0, BACKTRACK_WORDS);
                }
                else
                {
                    for (ulong i = 1; i <= wordDiff; i++)
                    {
                        int clearIdx = (int)((currentWordSeq + i) % BACKTRACK_WORDS);
                        _bitmap[clearIdx] = 0;
                    }
                }

                _lastSeq = packetId;
            }

            int wordIndex = (int)((packetId / WORD_BITS) % BACKTRACK_WORDS);
            int bitIndex = (int)(packetId % WORD_BITS);
            _bitmap[wordIndex] |= 1UL << bitIndex;
        }
    }
}
