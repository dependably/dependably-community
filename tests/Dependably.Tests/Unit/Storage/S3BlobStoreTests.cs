using System.Net;
using Amazon.S3;
using Amazon.S3.Model;
using Dependably.Storage;
using NSubstitute;
using S3Protocol = Amazon.S3.Protocol;

namespace Dependably.Tests.Unit.Storage;

[Trait("Category", "Unit")]
public sealed class S3BlobStoreTests
{
    private readonly IAmazonS3 _s3 = Substitute.For<IAmazonS3>();
    private S3BlobStore NewSut(string bucket = "test-bucket") => new(_s3, bucket);

    [Fact]
    public async Task PutAsync_PassesBucketAndKey_ToS3Sdk()
    {
        await using var sut = NewSut("the-bucket");
        await using var stream = new MemoryStream([1, 2, 3]);

        await sut.PutAsync("proxy/sha256/abc", stream);

        await _s3.Received(1).PutObjectAsync(
            Arg.Is<PutObjectRequest>(r =>
                r.BucketName == "the-bucket" &&
                r.Key == "proxy/sha256/abc" &&
                r.AutoCloseStream == false),
            Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task GetAsync_NotFound_Returns404Maps_ToNull_NotException()
    {
        _s3.GetObjectAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns<Task<GetObjectResponse>>(_ => throw new AmazonS3Exception("missing") { StatusCode = HttpStatusCode.NotFound });

        await using var sut = NewSut();
        Assert.Null(await sut.GetAsync("missing/key"));
    }

    [Fact]
    public async Task ExistsAsync_404_ReturnsFalse_OtherErrorPropagates()
    {
        _s3.GetObjectMetadataAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns<Task<GetObjectMetadataResponse>>(
                _ => throw new AmazonS3Exception("404") { StatusCode = HttpStatusCode.NotFound });

        await using var sut = NewSut();
        Assert.False(await sut.ExistsAsync("missing/key"));

        // Non-404 errors must propagate so callers see the real failure (not silently treated as absent).
        _s3.GetObjectMetadataAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns<Task<GetObjectMetadataResponse>>(
                _ => throw new AmazonS3Exception("perm denied") { StatusCode = HttpStatusCode.Forbidden });
        await Assert.ThrowsAsync<AmazonS3Exception>(() => sut.ExistsAsync("any/key"));
    }

    [Fact]
    public async Task GetTotalSizeAsync_IteratesPaginationCursors()
    {
        // Page 1: two objects + a continuation; page 2: one object, no continuation.
        var page1 = new ListObjectsV2Response
        {
            S3Objects = [new() { Size = 100 }, new() { Size = 250 }],
            NextContinuationToken = "PAGE2",
            IsTruncated = true,
        };
        var page2 = new ListObjectsV2Response
        {
            S3Objects = [new() { Size = 50 }],
            NextContinuationToken = null,
            IsTruncated = false,
        };

        _s3.ListObjectsV2Async(
                Arg.Is<ListObjectsV2Request>(r => r.ContinuationToken == null),
                Arg.Any<CancellationToken>())
            .Returns(page1);
        _s3.ListObjectsV2Async(
                Arg.Is<ListObjectsV2Request>(r => r.ContinuationToken == "PAGE2"),
                Arg.Any<CancellationToken>())
            .Returns(page2);

        await using var sut = NewSut();
        Assert.Equal(400, await sut.GetTotalSizeAsync());

        // Both pages were requested — proves the continuation was threaded through.
        await _s3.Received(2).ListObjectsV2Async(Arg.Any<ListObjectsV2Request>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task GetTotalSizeAsync_NullSizes_TreatedAsZero()
    {
        var page = new ListObjectsV2Response
        {
            S3Objects = [new() { Size = null }, new() { Size = 100 }],
            IsTruncated = false,
        };
        _s3.ListObjectsV2Async(Arg.Any<ListObjectsV2Request>(), Arg.Any<CancellationToken>())
            .Returns(page);

        await using var sut = NewSut();
        Assert.Equal(100, await sut.GetTotalSizeAsync());
    }

    [Fact]
    public async Task DeleteAsync_DelegatesToSdkWithBucketAndKey()
    {
        await using var sut = NewSut("b");
        await sut.DeleteAsync("k");
        await _s3.Received(1).DeleteObjectAsync("b", "k", Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task DisposeAsync_OnInjectedClient_DoesNotDisposeIt()
    {
        // When the caller provides the IAmazonS3, the wrapper does not own its lifecycle.
        var sut = new S3BlobStore(_s3, "b");
        await sut.DisposeAsync();
        // No call to Dispose() on the injected substitute.
        _s3.DidNotReceive().Dispose();
    }

    [Fact]
    public async Task ExistsAsync_NonNotFoundAmazonS3Exception_PropagatesException()
    {
        // A 403 Forbidden should propagate — it is a real failure, not a cache-miss.
        _s3.GetObjectMetadataAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns<Task<GetObjectMetadataResponse>>(
                _ => throw new AmazonS3Exception("Access denied") { StatusCode = HttpStatusCode.Forbidden });

        await using var sut = NewSut();

        await Assert.ThrowsAsync<AmazonS3Exception>(() => sut.ExistsAsync("private/key"));
    }

    [Fact]
    public async Task GetTotalSizeAsync_SingleObject_ReturnsTotalSize()
    {
        var page = new ListObjectsV2Response
        {
            S3Objects = [new() { Size = 1234 }],
            IsTruncated = false,
        };
        _s3.ListObjectsV2Async(Arg.Any<ListObjectsV2Request>(), Arg.Any<CancellationToken>())
            .Returns(page);

        await using var sut = NewSut();
        Assert.Equal(1234, await sut.GetTotalSizeAsync());
    }

    // AWSSDK v4 returns a null S3Objects, not an empty list, for an empty bucket or prefix.
    private void StubEmptyListing()
        => _s3.ListObjectsV2Async(Arg.Any<ListObjectsV2Request>(), Arg.Any<CancellationToken>())
            .Returns(new ListObjectsV2Response { S3Objects = null, IsTruncated = false });

    [Fact]
    public async Task GetTotalSizeAsync_EmptyBucket_NullS3Objects_ReturnsZero()
    {
        StubEmptyListing();

        await using var sut = NewSut();
        Assert.Equal(0, await sut.GetTotalSizeAsync());
    }

    [Fact]
    public async Task ListAsync_EmptyPrefix_NullS3Objects_YieldsNothing()
    {
        StubEmptyListing();

        await using var sut = NewSut();
        var listed = new List<BlobInfo>();
        await foreach (var b in sut.ListAsync("hosted/"))
        {
            listed.Add(b);
        }

        Assert.Empty(listed);
        await _s3.Received(1).ListObjectsV2Async(
            Arg.Is<ListObjectsV2Request>(r => r.Prefix == "hosted/"), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ListAsync_IteratesPaginationCursors_YieldingEveryObject()
    {
        var modified = new DateTime(2026, 3, 14, 9, 26, 53, DateTimeKind.Utc);
        var page1 = new ListObjectsV2Response
        {
            S3Objects =
            [
                new() { Key = "hosted/npm/left-pad-1.3.0.tgz", Size = 100, LastModified = modified },
                new() { Key = "hosted/npm/left-pad-1.3.1.tgz", Size = 250, LastModified = modified },
            ],
            NextContinuationToken = "PAGE2",
            IsTruncated = true,
        };
        var page2 = new ListObjectsV2Response
        {
            S3Objects = [new() { Key = "hosted/pypi/requests-2.32.3.tar.gz", Size = 50, LastModified = null }],
            NextContinuationToken = null,
            IsTruncated = false,
        };
        _s3.ListObjectsV2Async(
                Arg.Is<ListObjectsV2Request>(r => r.ContinuationToken == null),
                Arg.Any<CancellationToken>())
            .Returns(page1);
        _s3.ListObjectsV2Async(
                Arg.Is<ListObjectsV2Request>(r => r.ContinuationToken == "PAGE2"),
                Arg.Any<CancellationToken>())
            .Returns(page2);

        await using var sut = NewSut();
        var listed = new List<BlobInfo>();
        await foreach (var b in sut.ListAsync("hosted/"))
        {
            listed.Add(b);
        }

        Assert.Equal(
            [
                new BlobInfo("hosted/npm/left-pad-1.3.0.tgz", 100, new DateTimeOffset(modified, TimeSpan.Zero)),
                new BlobInfo("hosted/npm/left-pad-1.3.1.tgz", 250, new DateTimeOffset(modified, TimeSpan.Zero)),
                new BlobInfo("hosted/pypi/requests-2.32.3.tar.gz", 50, DateTimeOffset.MinValue),
            ],
            listed);
        await _s3.Received(2).ListObjectsV2Async(Arg.Any<ListObjectsV2Request>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task GetTotalSizeAsync_NullS3ObjectsOnTruncatedPage_StillFollowsContinuation()
    {
        // S3 may return a truncated page with no keys; the continuation must still be followed.
        _s3.ListObjectsV2Async(
                Arg.Is<ListObjectsV2Request>(r => r.ContinuationToken == null),
                Arg.Any<CancellationToken>())
            .Returns(new ListObjectsV2Response { S3Objects = null, NextContinuationToken = "PAGE2", IsTruncated = true });
        _s3.ListObjectsV2Async(
                Arg.Is<ListObjectsV2Request>(r => r.ContinuationToken == "PAGE2"),
                Arg.Any<CancellationToken>())
            .Returns(new ListObjectsV2Response { S3Objects = [new() { Size = 75 }], IsTruncated = false });

        await using var sut = NewSut();
        Assert.Equal(75, await sut.GetTotalSizeAsync());
    }

    // ── Presigned reads ───────────────────────────────────────────────────────

    [Fact]
    public void S3_AdvertisesThePresignCapability()
    {
        // SigV4 query signing uses the same credential that reads the object, so a store that
        // can serve a key can always sign one.
        var sut = NewSut();
        Assert.True(Assert.IsType<IPresignedReadBlobStore>(sut, exactMatch: false).SupportsPresignedReads);
    }

    [Fact]
    public async Task TryCreatePresignedReadUrlAsync_ExistingObject_SignsGetForTheGivenExpiry()
    {
        var expiresAt = new DateTimeOffset(2026, 6, 15, 12, 1, 0, TimeSpan.Zero);
        _s3.GetPreSignedURLAsync(Arg.Any<GetPreSignedUrlRequest>())
            .Returns("https://bucket.s3.amazonaws.com/oci/sha256/abc?X-Amz-Signature=deadbeef");

        await using var sut = NewSut("the-bucket");
        var url = await sut.TryCreatePresignedReadUrlAsync("oci/sha256/abc", expiresAt);

        Assert.NotNull(url);
        Assert.Equal("https://bucket.s3.amazonaws.com/oci/sha256/abc?X-Amz-Signature=deadbeef", url!.ToString());
        await _s3.Received(1).GetPreSignedURLAsync(Arg.Is<GetPreSignedUrlRequest>(r =>
            r.BucketName == "the-bucket"
            && r.Key == "oci/sha256/abc"
            && r.Verb == HttpVerb.GET
            && r.Expires == expiresAt.UtcDateTime));
    }

    [Theory]
    [InlineData("http://minio.internal:9000", S3Protocol.HTTP)]
    [InlineData("HTTP://minio.internal:9000", S3Protocol.HTTP)]
    [InlineData("https://minio.internal:9000", S3Protocol.HTTPS)]
    [InlineData(null, S3Protocol.HTTPS)]
    [InlineData("", S3Protocol.HTTPS)]
    public async Task TryCreatePresignedReadUrlAsync_SignsForTheConfiguredEndpointScheme(string? serviceUrl, S3Protocol expected)
    {
        // The SDK signs HTTPS unless told otherwise, so a plain-http S3-compatible endpoint would
        // get a Location naming a TLS port it does not listen on. A region-bound client has no
        // ServiceURL and stays on HTTPS.
        var config = Substitute.For<Amazon.Runtime.IClientConfig>();
        config.ServiceURL.Returns(serviceUrl);
        _s3.Config.Returns(config);
        _s3.GetPreSignedURLAsync(Arg.Any<GetPreSignedUrlRequest>()).Returns("http://minio.internal:9000/b/k?X-Amz-Signature=x");

        await using var sut = NewSut();
        await sut.TryCreatePresignedReadUrlAsync("k", DateTimeOffset.UnixEpoch);

        await _s3.Received(1).GetPreSignedURLAsync(Arg.Is<GetPreSignedUrlRequest>(r => r.Protocol == expected));
    }

    [Fact]
    public async Task TryCreatePresignedReadUrlAsync_HttpEndpoint_YieldsAnHttpUrlFromTheRealSdk()
    {
        // End to end through the SDK's own signer, which runs locally with no request to the endpoint.
        using var real = new AmazonS3Client(
            new Amazon.Runtime.BasicAWSCredentials("AKIDEXAMPLE", "secret"),
            new AmazonS3Config { ServiceURL = "http://minio.internal:9000", ForcePathStyle = true, AuthenticationRegion = "us-east-1" });
        _s3.Config.Returns(real.Config);
        _s3.GetPreSignedURLAsync(Arg.Any<GetPreSignedUrlRequest>())
            .Returns(ci => real.GetPreSignedURLAsync(ci.Arg<GetPreSignedUrlRequest>()));

        await using var sut = NewSut("bucket");
        var url = await sut.TryCreatePresignedReadUrlAsync("proxy/sha256/abc", new DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero));

        Assert.NotNull(url);
        Assert.Equal("http", url!.Scheme);
        Assert.Equal("minio.internal", url.Host);
        Assert.Equal(9000, url.Port);
    }

    [Fact]
    public async Task TryCreatePresignedReadUrlAsync_OnlyMints_WithoutAHeadRequest()
    {
        // The presign seam has already asked whether the object exists; a HEAD here would be a
        // second round-trip to S3 for every redirected read.
        _s3.GetPreSignedURLAsync(Arg.Any<GetPreSignedUrlRequest>())
            .Returns("https://bucket.s3.amazonaws.com/k?X-Amz-Signature=deadbeef");

        await using var sut = NewSut();
        Assert.NotNull(await sut.TryCreatePresignedReadUrlAsync("k", DateTimeOffset.UnixEpoch));
        await _s3.DidNotReceive().GetObjectMetadataAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task DisposeAsync_WhenOwnsClient_DisposesUnderlyingClient()
    {
        // Force _ownsClient = true via reflection so we can exercise the dispose path
        // without hitting a real AWS endpoint.
        var sut = new S3BlobStore(_s3, "b");
        var field = typeof(S3BlobStore).GetField("_ownsClient",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!;
        field.SetValue(sut, true);

        await sut.DisposeAsync();

        _s3.Received(1).Dispose();
    }
}
