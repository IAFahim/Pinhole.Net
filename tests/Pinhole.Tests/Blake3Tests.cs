using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Digests;
using Pinhole.Blobs;
using Xunit;
using CryptoBlake3 = global::Pinhole.Crypto.Blake3;

namespace Pinhole.Tests;

public sealed class Blake3Tests
{
    public static IEnumerable<object[]> Sizes() =>
        new object[][]
        {
            [0], [1], [63], [64], [65], [127], [128], [1023], [1024], [1025],
            [2047], [2048], [2049], [3072], [4096], [5000], [65536], [100_003],
        };

    [Theory]
    [MemberData(nameof(Sizes))]
    public void Root_MatchesBouncyCastle(int size)
    {
        byte[] data = RandomNumberGenerator.GetBytes(size);

        var reference = new Blake3Digest();
        var expected = new byte[32];
        reference.BlockUpdate(data, 0, data.Length);
        reference.DoFinal(expected, 0);

        Assert.Equal(expected, Blake3.Hash(data));
        var streaming = new Blake3.Tree(retainOutboard: false);
        streaming.Update(data);
        Assert.Equal(expected, streaming.RootHash());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Root_MatchesAcrossChunkBoundaries_WhenFedPiecewise(bool retainOutboard)
    {
        byte[] data = RandomNumberGenerator.GetBytes(10_000);
        var tree = new Blake3.Tree(retainOutboard);
        int pos = 0;
        var rng = new Random(42);
        while (pos < data.Length)
        {
            int take = Math.Min(rng.Next(1, 700), data.Length - pos);
            tree.Update(data.AsSpan(pos, take));
            pos += take;
        }

        var reference = new Blake3Digest();
        var expected = new byte[32];
        reference.BlockUpdate(data, 0, data.Length);
        reference.DoFinal(expected, 0);
        Assert.Equal(expected, tree.RootHash());
        Assert.Equal(data.Length, tree.TotalBytes);
    }

    [Fact]
    public void KnownEmptyVector_Matches()
    {

        byte[] root = Blake3.Hash([]);
        Assert.Equal("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", Convert.ToHexString(root).ToLowerInvariant());
    }

    [Fact]
    public void ChunkCvs_RecomputeFromData_AndReceiverTreeReproducesRoot()
    {
        byte[] data = RandomNumberGenerator.GetBytes(5000);
        var tree = new Blake3.Tree();
        tree.Update(data);
        byte[] root = tree.RootHash();
        IReadOnlyList<byte[]> cvs = tree.ChunkCvs;

        Assert.Equal(5, cvs.Count);
        for (int i = 0; i < cvs.Count; i++)
        {
            ReadOnlySpan<byte> chunk = data.AsSpan(i * Blake3.ChunkSize,
                Math.Min(Blake3.ChunkSize, data.Length - i * Blake3.ChunkSize));
            Assert.Equal(cvs[i], Blake3.ChunkCv(chunk, (ulong)i, root: false));
        }

        var receiver = new Blake3.Tree();
        for (int i = 0; i < cvs.Count; i++)
        {
            ReadOnlySpan<byte> chunk = data.AsSpan(i * Blake3.ChunkSize,
                Math.Min(Blake3.ChunkSize, data.Length - i * Blake3.ChunkSize));
            receiver.Update(chunk);
        }

        Assert.Equal(root, receiver.RootHash());
        Assert.NotEqual(cvs[0], cvs[4]);
    }

    [Theory]
    [InlineData(65535, 0)]
    [InlineData(65536, 0)]
    [InlineData(65537, 0)]
    [InlineData(131072, 0)]
    [InlineData(131073, 0)]
    [InlineData(131073, 1)]
    [InlineData(132096, 1024)]
    [InlineData(135169, 17)]
    [InlineData(197631, 1023)]
    public void ProviderSizedOutboardKeepsEveryScalarChainingValueAndTheLastChunk(int length, int prefix)
    {
        byte[] data = new byte[length];
        new Random(7727).NextBytes(data);
        var tree = new Blake3.Tree();
        tree.Update(data.AsSpan(0, prefix));
        int pos = prefix;
        while (pos < data.Length)
        {
            int take = Math.Min(Blake3.Tree.ProviderBufferSize, data.Length - pos);
            tree.UpdateProviderBuffer(data.AsSpan(pos, take));
            pos += take;
            Assert.Equal(pos, tree.TotalBytes);
        }

        var expected = new Blake3Digest();
        expected.BlockUpdate(data, 0, data.Length);
        var digest = new byte[32];
        expected.DoFinal(digest, 0);
        Assert.Equal(digest, tree.RootHash());
        IReadOnlyList<byte[]> cvs = tree.ChunkCvs;
        Assert.Equal((length + Blake3.ChunkSize - 1) / Blake3.ChunkSize, cvs.Count);
        Assert.Equal(cvs.Count, tree.ChunkCount);
        for (int i = 0; i < cvs.Count; i++)
        {
            int start = i * Blake3.ChunkSize;
            Assert.Equal(Blake3.ChunkCv(data.AsSpan(start, Math.Min(Blake3.ChunkSize, length - start)), (ulong)i, root: false), cvs[i]);
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(1024)]
    public void AlignedProviderCarrySurvivesMixedUpdatesAndEmptyReads(int ordinaryBytes)
    {
        int readSize = Blake3.Tree.ProviderBufferSize;
        byte[] data = new byte[4 * readSize + ordinaryBytes];
        new Random(47311).NextBytes(data);
        var tree = new Blake3.Tree();
        var reference = new Blake3.Tree();
        reference.Update(data);

        tree.UpdateProviderBuffer(data.AsSpan(0, readSize));
        tree.UpdateProviderBuffer(data.AsSpan(readSize, readSize));
        Assert.Equal(2 * readSize / Blake3.ChunkSize, tree.ChunkCount);
        Assert.Equal(2 * readSize, tree.TotalBytes);
        Assert.Equal(Blake3.ChunkCv(data.AsSpan(2 * readSize - Blake3.ChunkSize, Blake3.ChunkSize),
            (ulong)(tree.ChunkCount - 1), root: false), tree.ChunkCvs[^1]);
        tree.Update([]);
        tree.Update(data.AsSpan(2 * readSize, ordinaryBytes));
        tree.UpdateProviderBuffer(data.AsSpan(2 * readSize + ordinaryBytes, readSize));
        tree.UpdateProviderBuffer(data.AsSpan(3 * readSize + ordinaryBytes, readSize));

        Assert.Equal(reference.ChunkCount, tree.ChunkCount);
        Assert.Equal(data.Length, tree.TotalBytes);
        Assert.Equal(reference.RootHash(), tree.RootHash());
        IReadOnlyList<byte[]> expected = reference.ChunkCvs;
        IReadOnlyList<byte[]> actual = tree.ChunkCvs;
        Assert.Equal(expected.Count, actual.Count);
        for (int i = 0; i < expected.Count; i++)
        {
            Assert.Equal(expected[i], actual[i]);
        }
    }

    [Fact]
    public void DifferentData_ProducesDifferentRoots()
    {
        byte[] a = new byte[3000];
        byte[] b = new byte[3000];
        b[^1] = 1;
        Assert.NotEqual(Blake3.Hash(a), Blake3.Hash(b));
    }
    [Theory]
    [InlineData(false, 0)]
    [InlineData(false, 1)]
    [InlineData(false, 2)]
    [InlineData(true, 0)]
    [InlineData(true, 1)]
    [InlineData(true, 2)]
    public void ParentCompressionMatchesScalarWithOverlappingOutput(bool root, int destination)
    {
        const uint flags = CryptoBlake3.KeyedHash;
        var rng = new Random(3119);
        var key = new uint[8];
        var children = new uint[16];
        var output = new uint[8];
        var expected = new uint[16];
        for (int sample = 0; sample < 32; sample++)
        {
            rng.NextBytes(System.Runtime.InteropServices.MemoryMarshal.AsBytes(key.AsSpan()));
            rng.NextBytes(System.Runtime.InteropServices.MemoryMarshal.AsBytes(children.AsSpan()));
            CryptoBlake3.Compress(key, children, 0, CryptoBlake3.BlockSize,
                flags | CryptoBlake3.Parent | (root ? CryptoBlake3.Root : 0), expected);
            Span<uint> result = destination == 0 ? output.AsSpan() : children.AsSpan((destination - 1) * 8, 8);
            CryptoBlake3.ParentWords(children.AsSpan(0, 8), children.AsSpan(8, 8), key, flags, root, result);
            Assert.True(result.SequenceEqual(expected.AsSpan(0, 8)));
        }
    }

}
