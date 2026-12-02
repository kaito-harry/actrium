# loran-packages

`loran-packages` is Loran's content-addressed hosting for `.actr` files. It is
a plain static download service: each configured file is served by its
SHA-256 digest, so a Realm Profile's `packages[ref].href` may point at it.

The component does not resolve URI targets and is not advertised in the
authority descriptor. It is independent of authority discovery and of the
Publisher Registry:

- `/.well-known/actr` publishes the authority descriptor;
- the Publisher Registry manages Publisher identities and signing keys;
- `loran-packages` serves package bytes.

The default Loran daemon mounts the component at `/actr/packages`. Local files
are listed under `[services.packages]` as absolute `.actr` paths:

```toml
[services.packages]
artifacts = ["/srv/actr/packages/echo-ui-1.0.0.actr"]
```

Each file is served at `/actr/packages/artifact?sha256=<digest>`. The digest is
computed at startup; a file whose bytes change afterwards is no longer served
under the old digest. Each download streams a temporary file verified against
the requested digest. Consumers still verify the SHA-256 given by the Realm
Profile. Package hosting can equally move to another Loran node, an object
store, or a CDN without changing the Actor.

See the [Actr Realm Profile specification](../../actr/protocols/realm-profile.md).

## OCI delta packages

Set `[services.packages].delta_store` to an absolute operator-managed directory.
The distributor serves the published indexes and their segments at
`/actr/packages/artifact/index?sha256=<archive-digest>` and
`/actr/packages/artifact/segment?sha256=<archive-digest>&segment=<segment-digest>`.
The existing artifact URL provides the complete assembled archive. Only published
indexes are visible.

Prepare a signed OCI archive with `actr pkg delta prepare --package FILE
--store STAGING --index INDEX`. Copy `STAGING/blobs/` with authenticated
deployment access and skip blobs already present by SHA-256. Transfer the index
to a staging path. On the distributor host run `actr pkg delta publish --store
STORE --index INDEX --pubkey PUBLISHER_KEY` to verify the signed package and
publish the index. A failed verification leaves the index unpublished.

`actr realm fetch-packages` can reuse verified blobs from
`~/.actr/cache/packages` or OCI layers in an older archive under its output
directory. Completed segments can be reused after an interrupted download. The
final archive still goes through Realm SHA-256 and Publisher verification.
