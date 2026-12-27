# Releasing

Releases run in GitHub Actions on a `vX.Y.Z` tag (and from the daily `refresh-table`
workflow, which starts `release.yml` with `workflow_dispatch` so that npm sees
`release.yml` as the publisher). They publish GitHub Release binaries with goreleaser and the npm
packages with trusted publishing (OIDC). There are no long-lived tokens or repo
secrets. The last step moves the major tag (`v1`) to the release, so
`uses: badmintoncryer/cfn-exec-policy@v1` in a workflow picks it up, and publishes the GitHub
Release, which is a draft until then. With release immutability turned on in the repository settings,
a published release keeps its tag and files for good. If a run fails halfway, re-run it.
To fix a published release, cut a new version.

## One-time setup (npm)

Trusted publishing can only be configured for packages that already exist, so
the very first version is published from a laptop. Needs npm >= 11.10 and 2FA on
the npm account.

```sh
npm login
scripts/npm-publish.sh 0.0.1          # creates all 7 packages
pkgs="cfn-exec-policy cdk-exec-policy"
for p in darwin-arm64 darwin-x64 linux-x64 linux-arm64 win32-x64; do pkgs="$pkgs cfn-exec-policy-$p"; done
for p in $pkgs; do
  npm trust github "$p" --repo badmintoncryer/cfn-exec-policy --file release.yml --allow-publish -y
done
```

Then, on npmjs.com, set each package's publishing access to "Require two-factor
authentication and disallow tokens", so trusted publishing is the only way in.

## Cutting a release

```sh
git tag v0.1.0 && git push origin v0.1.0
```

Without pushing a tag yourself, run the `tag-release` workflow (Actions tab, or
`gh workflow run tag-release.yml -f tag=v0.1.0`). It tags the head of main (or
the `sha` input) and starts `release.yml` for the tag.

A new platform (a new `cfn-exec-policy-<os>-<cpu>` package) needs the same
first-publish + `npm trust` step before its first release.
