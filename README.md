# zonscan

Check the dependencies in a Zig project's `build.zig.zon` for known vulnerabilities.

Zig has no advisory database, and Dependabot, `osv-scanner` and similar tools
do not read `build.zig.zon`. But most Zig packages that carry real security
risk wrap a C library (zlib, OpenSSL, libpng, libgit2...) fetched straight
from its upstream repository, and those repositories are tracked by
[OSV](https://osv.dev). zonscan reads the tag or commit each dependency pins
and asks OSV about it.

```
$ zig build --fetch=all
$ zonscan
zlib  https://github.com/madler/zlib @ v1.3.1
  CVE-2026-22184  zlib <= 1.3.1.2 untgz Global Buffer Overflow in TGZfname()
      https://osv.dev/vulnerability/CVE-2026-22184
  CVE-2026-27171  zlib before 1.3.2 allows CPU consumption via crc32_combine64 and crc32_combine_gen64 because x2nmodp
      https://osv.dev/vulnerability/CVE-2026-27171

openssl  commit fb7fab9fa6f4869eaa8fbb97e0d593159f03ffe4
  CVE-2025-9232  Out-of-bounds read in HTTP client no_proxy handling
      https://osv.dev/vulnerability/CVE-2025-9232
  ...

15 dependencies scanned, 3 vulnerable (26 advisories), 1 not recognized.
```

That is a real run against the Zig packaging of FFmpeg from
[allyourcodebase](https://github.com/allyourcodebase). OpenSSL comes in
through a wrapper package, so the upstream commit that is actually compiled
appears nowhere in the project's own `build.zig.zon`.

## Install

Prebuilt binaries for Linux, macOS and Windows are on the
[releases page](https://github.com/eduardperreca/zonscan/releases).

To build from source (requires Zig 0.17.1):

```
git clone https://github.com/eduardperreca/zonscan
cd zonscan
zig build -Doptimize=ReleaseSafe
cp zig-out/bin/zonscan ~/.local/bin/
```

## Usage

```
zonscan [project-dir]
```

Run `zig build --fetch=all` in the project first. Zig unpacks every package
of the tree into `zig-pkg/`, and zonscan follows each one's own
`build.zig.zon` from there. Without it, only direct dependencies are checked
and zonscan says how many it could not follow.

When a dependency pins a tag, zonscan asks `git ls-remote` for the commit
behind it and queries OSV by commit, which matches more advisories than the
tag name does (OpenSSL 3.3.2: 6 by tag, 21 by commit). If `git` is not
installed or the repository is unreachable, it falls back to the tag.

Exit status is `0` when nothing is found, `1` when at least one dependency
has a known vulnerability, and `2` on error, so it can gate a CI job.

## GitHub Action

```yaml
- uses: actions/checkout@v5
- uses: mlugg/setup-zig@v2
- run: zig build --fetch=all
- uses: eduardperreca/zonscan@v0
```

The job fails when a dependency has a known vulnerability. Inputs: `path`
(project directory, default `.`) and `version` (release tag, default
`latest`). Runs on Linux and macOS runners.

## What it recognizes

| URL in `build.zig.zon` | Checked as |
|---|---|
| `git+https://host/owner/repo#<commit>` | commit |
| `git+https://host/owner/repo?ref=<tag>` or `#<tag>` | repo + tag |
| `https://github.com/o/r/archive/refs/tags/<tag>.tar.gz` | repo + tag |
| `https://github.com/o/r/archive/<commit>.tar.gz` | commit |
| `https://github.com/o/r/releases/download/<tag>/...` | repo + tag |
| `https://<gitlab>/group/project/-/archive/<tag>/...` | repo + tag |
| Codeberg / Forgejo `archive/` URLs | same as GitHub |

Anything else (a tarball on a project's own website, a branch archive) is
listed as not recognized and skipped.

## Limitations

- OSV matches commits and tags against version ranges built from CVE data.
  Ranges are sometimes wider than the real fix, so check each finding before
  acting on it.
- A wrapper repository with no upstream history (for example a fork that
  vendors the sources at one commit) is not known to OSV. Its own
  dependencies are still followed if they point upstream.
- `.path` dependencies are followed but not checked themselves: there is no
  revision to look up.
- Pure Zig packages have no advisories anywhere yet. zonscan reports nothing
  for them, which is not the same as being safe.

## License

MIT
