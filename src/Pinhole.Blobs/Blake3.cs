using System.Runtime.Intrinsics.X86;
using System.Buffers.Binary;
using System.Runtime.Intrinsics;

namespace Pinhole.Blobs;

public static class Blake3
{
    public const int ChunkSize = Crypto.Blake3.ChunkSize;

    public const int BlockSize = Crypto.Blake3.BlockSize;

    public static byte[] Hash(ReadOnlySpan<byte> data) => Crypto.Blake3.Hash(data);

    public static byte[] ChunkCv(ReadOnlySpan<byte> chunk, ulong index, bool root)
    {
        Span<uint> words = stackalloc uint[8];
        Crypto.Blake3.HashChunk(chunk, index, root, words);
        byte[] cv = new byte[32];
        for (int i = 0; i < 8; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(cv.AsSpan(4 * i), words[i]);
        }

        return cv;
    }

    public sealed class Tree
    {
        private readonly bool _retainOutboard;

        public Tree() : this(retainOutboard: true) { }

        internal Tree(bool retainOutboard) => _retainOutboard = retainOutboard;

        private readonly List<byte[]> _chunkCvs = new();
        private readonly uint[] _stack = new uint[8 * Crypto.Blake3.MaxStackDepth];
        private readonly long[] _stackChunks = new long[Crypto.Blake3.MaxStackDepth];
        private readonly byte[] _pending = new byte[ChunkSize];
        private int _pendingLen;
        private uint[]? _providerCarry;
        private bool _providerCarryValid;
        private ulong _chunkCounter;
        private long _totalBytes;
        private int _stackCount;
        private byte[]? _root;

        public long TotalBytes => _totalBytes;

        public int ChunkCount => checked((int)_chunkCounter) + (_pendingLen > 0 || _totalBytes == 0 ? 1 : 0);

        public IReadOnlyList<byte[]> ChunkCvs => ChunkCvSnapshot;

        internal byte[][] ProviderChunkCvs =>
            _retainOutboard && _totalBytes == 0 ? Array.Empty<byte[]>() : ChunkCvSnapshot;

        private byte[][] ChunkCvSnapshot
        {
            get
            {
                if (!_retainOutboard) throw new InvalidOperationException("this hash does not retain an outboard");
                byte[][] cvs = new byte[_chunkCvs.Count + (_pendingLen > 0 ? 1 : 0)][];
                for (int i = 0; i < _chunkCvs.Count; i++)
                {
                    cvs[i] = _chunkCvs[i];
                }

                if (_pendingLen > 0)
                {
                    cvs[^1] = ChunkCv(_pending.AsSpan(0, _pendingLen), _chunkCounter, root: false);
                }

                return cvs;
            }
        }

        public void Update(ReadOnlySpan<byte> data)
        {
            if (_root is not null)
            {
                throw new InvalidOperationException("the tree is already finalized");
            }

            if (_retainOutboard)
            {
                if (!data.IsEmpty) _providerCarryValid = false;

                Span<uint> chunkCv = stackalloc uint[8];
                while (data.Length > 0)
                {
                    int take = Math.Min(data.Length, ChunkSize - _pendingLen);
                    data[..take].CopyTo(_pending.AsSpan(_pendingLen, take));
                    _pendingLen += take;
                    data = data[take..];
                    _totalBytes += take;
                    if (_pendingLen == ChunkSize && data.Length > 0)
                    {
                        Crypto.Blake3.HashChunkWords(_pending, _chunkCounter, Crypto.Blake3.IvWords, 0, root: false, chunkCv);
                        _chunkCvs.Add(WordsToBytes(chunkCv));
                        Crypto.Blake3.PushCv(chunkCv, 1, _stack, _stackChunks, ref _stackCount, Crypto.Blake3.IvWords, 0);
                        _pendingLen = 0;
                        _chunkCounter++;
                    }
                }

                return;
            }

            Crypto.Blake3.UpdateChunks(data, Crypto.Blake3.IvWords, 0, _pending, ref _pendingLen, ref _chunkCounter,
                ref _totalBytes, _stack, _stackChunks, ref _stackCount);
        }

        internal const int ProviderBufferSize = 64 * ChunkSize;

        internal void UpdateProviderBuffer(ReadOnlySpan<byte> data)
        {
            if (data.Length != ProviderBufferSize || !_retainOutboard
                || !Vector128.IsHardwareAccelerated || Crypto.Blake3.SimdBypass)
            {
                Update(data);
                return;
            }

            if (_root is not null)
            {
                throw new InvalidOperationException("the tree is already finalized");
            }

            if (_pendingLen == 0 || _providerCarryValid)
            {
                UpdateAlignedProviderBuffer(data);
                return;
            }

            Span<uint> batch = stackalloc uint[8 * (ProviderBufferSize / ChunkSize)];
            int carried = 0;
            if (_pendingLen != 0)
            {
                int fill = ChunkSize - _pendingLen;
                data[..fill].CopyTo(_pending.AsSpan(_pendingLen, fill));
                data = data[fill..];
                Crypto.Blake3.HashChunkWords(_pending, _chunkCounter, Crypto.Blake3.IvWords, 0, root: false, batch[..8]);
                carried = 1;
            }

            int chunks = Crypto.Blake3.HashBatch(data, _chunkCounter + (ulong)carried,
                (data.Length - 1) / ChunkSize, Crypto.Blake3.IvWords, 0, batch[(8 * carried)..], useProviderTail: true);
            int complete = chunks + carried;
            for (int i = 0; i < complete; i++)
            {
                ReadOnlySpan<uint> cv = batch.Slice(i * 8, 8);
                _chunkCvs.Add(WordsToBytes(cv));
                Crypto.Blake3.PushCv(cv, 1, _stack, _stackChunks, ref _stackCount, Crypto.Blake3.IvWords, 0);
            }

            ReadOnlySpan<byte> tail = data[(chunks * ChunkSize)..];
            tail.CopyTo(_pending);
            _pendingLen = tail.Length;
            _chunkCounter += (ulong)complete;
            _totalBytes += ProviderBufferSize;
        }

        private void UpdateAlignedProviderBuffer(ReadOnlySpan<byte> data)
        {
            const int count = ProviderBufferSize / ChunkSize;
            Span<uint> batch = stackalloc uint[8 * count];
            uint[] carry = _providerCarry ??= new uint[8];
            int carried = _providerCarryValid ? 1 : 0;
            Span<uint> parents = stackalloc uint[count * 4];
            bool usePairs = Avx512F.VL.IsSupported && ((_chunkCounter + (ulong)carried) % count == 0);
            if (usePairs)
                Crypto.Blake3.HashProviderPairs(data, _chunkCounter + (ulong)carried, batch, parents);
            else
                Crypto.Blake3.HashBatch(data, _chunkCounter + (ulong)carried,
                    count, Crypto.Blake3.IvWords, 0, batch);

            if (carried != 0)
            {
                _chunkCvs.Add(WordsToBytes(carry));
                Crypto.Blake3.PushCv(carry, 1, _stack, _stackChunks, ref _stackCount, Crypto.Blake3.IvWords, 0);
            }

            for (int i = 0; i < count - 1; i++)
            {
                ReadOnlySpan<uint> cv = batch.Slice(i * 8, 8);
                _chunkCvs.Add(WordsToBytes(cv));
                if (!usePairs || i == count - 2)
                    Crypto.Blake3.PushCv(cv, 1, _stack, _stackChunks, ref _stackCount, Crypto.Blake3.IvWords, 0);
                else if ((i & 1) != 0)
                    Crypto.Blake3.PushCv(parents.Slice(i / 2 * 8, 8), 2, _stack, _stackChunks, ref _stackCount, Crypto.Blake3.IvWords, 0);
            }

            batch[^8..].CopyTo(carry);
            data[^ChunkSize..].CopyTo(_pending);
            _pendingLen = ChunkSize;
            _providerCarryValid = true;
            _chunkCounter += (ulong)(count - 1 + carried);
            _totalBytes += ProviderBufferSize;
        }

        public byte[] RootHash()
        {
            if (_root is not null)
            {
                return _root;
            }

            byte[] digest = new byte[32];
            Crypto.Blake3.FinishChunks(digest, Crypto.Blake3.IvWords, 0, _pending, _pendingLen, _chunkCounter, _stack, _stackCount);
            return _root = digest;
        }

        private static byte[] WordsToBytes(ReadOnlySpan<uint> words)
        {
            byte[] cv = new byte[32];
            for (int i = 0; i < 8; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(cv.AsSpan(4 * i), words[i]);
            }

            return cv;
        }
    }
}
