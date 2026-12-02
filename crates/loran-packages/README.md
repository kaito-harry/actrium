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

## Publish a package

Set `[services.packages].store` to an absolute operator-managed directory.
Install a compatible `actr` executable on the distributor host and give the
authorized SSH account access to that directory. Then publish a signed package:

```sh
actr pkg publish --package service.actr \
  --to ssh://operator@packages.example/srv/actr/packages
```

The command uses the configured Publisher keychain, or `--pubkey` to specify a
verification key. SSH authenticates the operator and the host. Publication
verifies the complete archive against that key before making it available; the
operator is responsible for trusting the selected Publisher key. A failed or
interrupted upload does not publish an index. Uploads and subsequent downloads
automatically reuse previously verified content where possible.

The result includes the whole-archive SHA-256. With the standard route, use
`https://packages.example/actr/packages/artifact?sha256=<digest>` as the
Realm Profile package URL. `actr realm fetch-packages` verifies the downloaded
archive against the selected digest and the Publisher Profile. An ordinary
full-archive download remains available when content reuse is unavailable.
