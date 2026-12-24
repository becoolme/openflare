# workerd fork binary — provenance

- Upstream: <https://github.com/cloudflare/workerd>
- Fork: <https://github.com/becoolme/workerd>
- Pin of record: `deploy/docker/workerd.lock` (`source`, `version`,
  `upstream.version`, `upstream.commit`, and per-platform binary digests).
- License: Apache-2.0 (`LICENSE` copied verbatim from the pinned fork commit;
  upstream workerd has no NOTICE file, see `NOTICE` for the fork provenance
  statement).

The release images and runtime packs redistribute the compiled `workerd`
binary fetched and digest-verified through `scripts/fetch-workerd.sh`. They do
not contain the workerd source tree.
