using System.Reflection;
using System.Runtime;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using Blake = Pinhole.Blobs.Blake3;
using Primitive = Pinhole.Crypto.Blake3;
using Hasher = Pinhole.Crypto.Blake3Hasher;

const int Blocks = 512;
const int Bytes = 64 * 1024;
const long Limit = 512 * 1024;

if (args.Length is < 1 or > 2 || args[0] is not ("cold" or "warm" or "plant")
    || (args.Length == 2 && args[1] != "--scalar"))
    throw new ArgumentException("Expected one of cold/warm/plant and optional --scalar.");
bool scalar = args.Length == 2;
if (scalar) ForceScalar();

string mode = args[0];
bool planted = mode == "plant";
byte[] buffer = new byte[Bytes];
new Random(0x34).NextBytes(buffer);
if (mode == "warm") Warm(buffer);

var tree = new Blake.Tree(retainOutboard: planted);
long processBefore = CollectAndSample();
long threadBefore = GC.GetAllocatedBytesForCurrentThread();
for (int block = 0; block < Blocks; block++) tree.Update(buffer);
long threadAllocated = GC.GetAllocatedBytesForCurrentThread() - threadBefore;
long processAfter = CollectAndSample();

long processDelta = processAfter - processBefore;
var list = Read<List<byte[]>>(tree, "_chunkCvs");
int stack = Read<uint[]>(tree, "_stack").Length;
int stackChunks = Read<long[]>(tree, "_stackChunks").Length;
int pending = Read<byte[]>(tree, "_pending").Length;
bool unfinalized = Read<byte[]?>(tree, "_root") is null;
int malformedCvs = 0;
foreach (byte[] value in list)
    if (value.Length != 32) malformedCvs++;
bool executed = tree.TotalBytes == Blocks * (long)Bytes
    && tree.ChunkCount == (Blocks * Bytes) / Blake.ChunkSize;
bool fixedShape = stack == 512 && stackChunks == 64 && pending == Bytes / 64 && unfinalized;
bool ownsOutboard = list.Count != 0 || list.Capacity != 0;
bool shapeMatches = planted
    ? list.Count == tree.ChunkCount - 1 && list.Capacity >= list.Count && malformedCvs == 0
    : !ownsOutboard;
var oracle = new Hasher();
for (int block = 0; block < Blocks; block++) oracle.Update(buffer);
byte[] root = tree.RootHash();
bool rootMatches = root.AsSpan().SequenceEqual(oracle.Finish())
    && Convert.ToHexString(Primitive.Hash([])) == "AF1349B9F5F9A1A6A0404DEA36DCC9499BCB25C9ADC112B7CC9A93CAE41F3262";
bool overProcessLimit = processDelta > Limit;
Console.WriteLine(
    $"mode={mode} runtime={Environment.Version} os={RuntimeInformation.OSDescription.Replace(' ', '_')} " +
    $"arch={RuntimeInformation.ProcessArchitecture} vector128={Vector128.IsHardwareAccelerated} forceScalar={scalar} serverGc={GCSettings.IsServerGC} " +
    $"before={processBefore} after={processAfter} delta={processDelta} threshold={Limit} threadAllocated={threadAllocated} " +
    $"total={tree.TotalBytes} chunks={tree.ChunkCount} outboardCount={list.Count} capacity={list.Capacity} " +
    $"stack={stack} stackChunks={stackChunks} pending={pending} unfinalizedBeforeRoot={unfinalized} " +
    $"root={Convert.ToHexString(root)} rootMatches={rootMatches} shapeMatches={shapeMatches}");
GC.KeepAlive(tree);
GC.KeepAlive(buffer);
return (ownsOutboard ? 1 : 0) | (overProcessLimit ? 2 : 0) |
    (shapeMatches && fixedShape && executed && rootMatches ? 0 : 4);

static long CollectAndSample()
{
    GC.Collect();
    GC.WaitForPendingFinalizers();
    GC.Collect();
    return GC.GetTotalMemory(false);
}

[MethodImpl(MethodImplOptions.NoInlining)]
static void Warm(byte[] buffer)
{
    var tree = new Blake.Tree(retainOutboard: false);
    for (int block = 0; block < Blocks; block++) tree.Update(buffer);
    _ = tree.RootHash();
}

[MethodImpl(MethodImplOptions.NoInlining)]
static void ForceScalar() => Primitive.SimdBypass = true;

static T Read<T>(Blake.Tree tree, string name) =>
    (T)(typeof(Blake.Tree).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)
        ?? throw new MissingFieldException(typeof(Blake.Tree).FullName, name)).GetValue(tree)!;
