//! zonscan: check the dependencies in build.zig.zon against the OSV database.
//!
//! Zig has no advisory database of its own, but most packages that carry
//! security risk wrap a C library (zlib, openssl, libpng...) fetched from its
//! upstream repo. Those repos are tracked by OSV, so a dependency URL that
//! pins a tag or commit can be checked directly.

const std = @import("std");
const Ast = std.zig.Ast;
const mem = std.mem;
const Io = std.Io;
const Allocator = mem.Allocator;

const usage =
    \\usage: zonscan [project-dir]
    \\
    \\Reads build.zig.zon in project-dir (default: current directory) and
    \\checks every dependency against https://osv.dev.
    \\Run `zig build --fetch=all` first to include transitive dependencies.
    \\
    \\Exit status: 0 no known vulnerabilities, 1 vulnerabilities found, 2 error.
    \\
;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);

    var out_buf: [4096]u8 = undefined;
    var out_file: Io.File.Writer = .init(.stdout(), io, &out_buf);
    const out = &out_file.interface;

    var root_path: []const u8 = ".";
    for (args[1..]) |arg| {
        if (mem.eql(u8, arg, "-h") or mem.eql(u8, arg, "--help")) {
            try out.writeAll(usage);
            return out.flush();
        }
        root_path = arg;
    }

    const root = Io.Dir.cwd().openDir(io, root_path, .{}) catch |err| fatal("cannot open {s}: {t}", .{ root_path, err });

    var walker: Walker = .{
        .arena = arena,
        .io = io,
        .pkg_dir = root.openDir(io, "zig-pkg", .{}) catch null,
    };
    walker.walk(root) catch |err| fatal("{s}/build.zig.zon: {t}", .{ root_path, err });

    // git must fail on private or missing repos instead of asking for a password.
    try init.environ_map.put("GIT_TERMINAL_PROMPT", "0");

    var client: std.http.Client = .{ .allocator = arena, .io = io };
    defer client.deinit();

    var vulnerable: usize = 0;
    var advisories: usize = 0;
    var unrecognized: usize = 0;

    for (walker.deps.items) |dep| {
        const query = resolve(dep.url) orelse {
            unrecognized += 1;
            try out.print("?  {s}  {s}  (source not recognized, skipped)\n", .{ dep.name, dep.url });
            continue;
        };
        // OSV matches commits more completely than tag names (openssl-3.3.2:
        // 6 advisories by tag, 21 by its commit), so look the commit up first.
        const osv_query: Query = switch (query) {
            .commit => query,
            .tag => |t| if (tagCommit(arena, io, init.environ_map, t.repo, t.tag)) |c| .{ .commit = c } else query,
        };
        const vulns = queryOsv(arena, &client, osv_query) catch |err| fatal("osv.dev query for {s} failed: {t}", .{ dep.name, err });
        if (vulns.len == 0) continue;

        vulnerable += 1;
        advisories += vulns.len;
        switch (query) {
            .commit => |c| try out.print("\n{s}  commit {s}\n", .{ dep.name, c }),
            .tag => |t| try out.print("\n{s}  {s} @ {s}\n", .{ dep.name, t.repo, t.tag }),
        }
        for (vulns) |v| {
            try out.print("  {s}  {s}\n      https://osv.dev/vulnerability/{s}\n", .{ v.id, oneLine(v.summary orelse v.details), v.id });
        }
    }

    try out.print("\n{d} dependencies scanned, {d} vulnerable ({d} advisories), {d} not recognized.\n", .{
        walker.deps.items.len, vulnerable, advisories, unrecognized,
    });
    if (walker.not_fetched > 0) {
        try out.print("{d} not fetched, so their own dependencies were not scanned. Run `zig build --fetch=all` for a full scan.\n", .{walker.not_fetched});
    }
    try out.flush();
    if (vulnerable > 0) std.process.exit(1);
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("zonscan: " ++ fmt ++ "\n", args);
    std.process.exit(2);
}

/// First line of an advisory text, cut to fit a terminal row.
fn oneLine(text: []const u8) []const u8 {
    const line = text[0 .. mem.indexOfScalar(u8, text, '\n') orelse text.len];
    return line[0..@min(line.len, 100)];
}

// ---------------------------------------------------------------------------
// Dependency tree

const Dep = struct { name: []const u8, url: []const u8 };

const Walker = struct {
    arena: Allocator,
    io: Io,
    /// zig-pkg/ in the project root: where `zig build --fetch` unpacks
    /// every package of the tree, keyed by hash.
    pkg_dir: ?Io.Dir,
    deps: std.ArrayList(Dep) = .empty,
    seen: std.StringHashMapUnmanaged(void) = .empty,
    not_fetched: usize = 0,

    fn walk(w: *Walker, dir: Io.Dir) !void {
        const src = try dir.readFileAllocOptions(w.io, "build.zig.zon", w.arena, .limited(1 << 20), .of(u8), 0);
        for (try parseManifest(w.arena, src)) |entry| {
            if (entry.path) |p| {
                const sub = dir.openDir(w.io, p, .{}) catch continue;
                w.walk(sub) catch {};
                continue;
            }
            const url = entry.url orelse continue;
            if ((try w.seen.getOrPut(w.arena, url)).found_existing) continue;
            try w.deps.append(w.arena, .{ .name = entry.name, .url = url });

            const hash = entry.hash orelse continue;
            const pkg_dir = w.pkg_dir orelse {
                w.not_fetched += 1;
                continue;
            };
            const sub = pkg_dir.openDir(w.io, hash, .{}) catch {
                w.not_fetched += 1;
                continue;
            };
            // A package without a manifest has no dependencies of its own.
            w.walk(sub) catch {};
        }
    }
};

const ManifestDep = struct {
    name: []const u8,
    url: ?[]const u8 = null,
    hash: ?[]const u8 = null,
    path: ?[]const u8 = null,
};

/// Extracts `.dependencies` from a build.zig.zon source. Walks the syntax
/// tree the same way the Zig build runner does, so it accepts any manifest
/// `zig build` accepts.
fn parseManifest(arena: Allocator, src: [:0]const u8) ![]ManifestDep {
    var ast = try Ast.parse(arena, src, .{ .mode = .zon });
    if (ast.errors.len > 0) return error.InvalidManifest;

    var buf: [2]Ast.Node.Index = undefined;
    const top = ast.fullStructInit(&buf, ast.nodeData(.root).node) orelse return error.InvalidManifest;

    var result: std.ArrayList(ManifestDep) = .empty;
    for (top.ast.fields) |field| {
        if (!mem.eql(u8, try fieldName(arena, &ast, field), "dependencies")) continue;
        var deps_buf: [2]Ast.Node.Index = undefined;
        const deps = ast.fullStructInit(&deps_buf, field) orelse return error.InvalidManifest;

        for (deps.ast.fields) |dep_node| {
            var dep: ManifestDep = .{ .name = try fieldName(arena, &ast, dep_node) };
            var dep_buf: [2]Ast.Node.Index = undefined;
            const body = ast.fullStructInit(&dep_buf, dep_node) orelse return error.InvalidManifest;
            for (body.ast.fields) |kv| {
                if (ast.nodeTag(kv) != .string_literal) continue;
                const value = try std.zig.string_literal.parseAlloc(arena, ast.tokenSlice(ast.nodeMainToken(kv)));
                const key = try fieldName(arena, &ast, kv);
                if (mem.eql(u8, key, "url")) dep.url = value;
                if (mem.eql(u8, key, "hash")) dep.hash = value;
                if (mem.eql(u8, key, "path")) dep.path = value;
            }
            try result.append(arena, dep);
        }
    }
    return result.items;
}

/// Name of the `.name = value` field whose value is `node`.
fn fieldName(arena: Allocator, ast: *const Ast, node: Ast.Node.Index) ![]const u8 {
    const name = ast.tokenSlice(ast.firstToken(node) - 2);
    // @"quoted-identifier"
    if (name[0] == '@') return std.zig.string_literal.parseAlloc(arena, name[1..]);
    return name;
}

// ---------------------------------------------------------------------------
// URL -> OSV query

const Query = union(enum) {
    commit: []const u8,
    tag: struct { repo: []const u8, tag: []const u8 },
};

/// Maps a dependency URL to the upstream repo and the tag or commit it pins.
/// Returns null when the URL does not say which upstream revision it is.
fn resolve(url: []const u8) ?Query {
    if (mem.cutPrefix(u8, url, "git+")) |git_url| {
        // git+https://host/owner/repo[.git][?ref=REF][#COMMIT_OR_REF]
        const base, const fragment = mem.cutScalar(u8, git_url, '#') orelse .{ git_url, "" };
        const repo_url, const ref = mem.cut(u8, base, "?ref=") orelse .{ base, "" };
        const repo = mem.cutSuffix(u8, repo_url, ".git") orelse repo_url;
        const rev = if (fragment.len > 0) fragment else ref;
        return if (rev.len > 0) revision(repo, rev) else null;
    }

    // GitLab: https://host/group/project/-/archive/REF/project-REF.tar.gz
    if (mem.cut(u8, url, "/-/archive/")) |parts| {
        const repo, const rest = parts;
        const rev, _ = mem.cutScalar(u8, rest, '/') orelse return null;
        return revision(repo, rev);
    }

    // GitHub and Gitea/Forgejo (Codeberg) archive and release URLs.
    inline for (.{ "https://github.com/", "https://codeberg.org/" }) |host| {
        if (mem.cutPrefix(u8, url, host)) |path| {
            const owner_end = mem.indexOfScalar(u8, path, '/') orelse return null;
            const repo_end = mem.indexOfScalarPos(u8, path, owner_end + 1, '/') orelse return null;
            const repo = url[0 .. host.len + repo_end];
            const tail = path[repo_end + 1 ..];

            if (mem.cutPrefix(u8, tail, "archive/refs/tags/")) |t| return revision(repo, stripArchiveExt(t));
            // refs/heads/BRANCH moves over time: no fixed revision to check.
            if (mem.startsWith(u8, tail, "archive/refs/")) return null;
            if (mem.cutPrefix(u8, tail, "archive/")) |t| return revision(repo, stripArchiveExt(t));
            if (mem.cutPrefix(u8, tail, "releases/download/")) |t| {
                const rev, _ = mem.cutScalar(u8, t, '/') orelse return null;
                return revision(repo, rev);
            }
            return null;
        }
    }
    return null;
}

/// The commit a tag points to, from `git ls-remote`. Null if git is missing,
/// the repo is unreachable, or the tag does not exist.
fn tagCommit(arena: Allocator, io: Io, env: *const std.process.Environ.Map, repo: []const u8, tag: []const u8) ?[]const u8 {
    // The repo comes from an untrusted manifest: only let git speak plain
    // https, never transports like ext:: that run commands.
    if (!mem.startsWith(u8, repo, "https://")) return null;
    const ref = std.fmt.allocPrint(arena, "refs/tags/{s}", .{tag}) catch return null;
    const peeled = std.fmt.allocPrint(arena, "{s}^{{}}", .{ref}) catch return null;
    const res = std.process.run(arena, io, .{
        .argv = &.{ "git", "ls-remote", "--", repo, ref, peeled },
        .environ_map = env,
    }) catch return null;
    if (!res.term.success()) return null;
    return parseLsRemote(res.stdout);
}

/// An annotated tag is listed twice: the tag object, then `^{}` with the
/// commit it points to. A lightweight tag is listed once, as the commit.
fn parseLsRemote(out: []const u8) ?[]const u8 {
    var commit: ?[]const u8 = null;
    var lines = mem.splitScalar(u8, out, '\n');
    while (lines.next()) |line| {
        const sha, const name = mem.cutScalar(u8, line, '\t') orelse continue;
        if (!isCommitHash(sha)) continue;
        if (commit == null or mem.endsWith(u8, name, "^{}")) commit = sha;
    }
    return commit;
}

fn revision(repo: []const u8, rev: []const u8) Query {
    if (isCommitHash(rev)) return .{ .commit = rev };
    return .{ .tag = .{ .repo = repo, .tag = rev } };
}

fn isCommitHash(s: []const u8) bool {
    if (s.len != 40) return false;
    for (s) |c| if (!std.ascii.isHex(c)) return false;
    return true;
}

fn stripArchiveExt(s: []const u8) []const u8 {
    for ([_][]const u8{ ".tar.gz", ".tgz", ".tar.xz", ".tar.zst", ".tar.bz2", ".tar", ".zip" }) |ext| {
        if (mem.cutSuffix(u8, s, ext)) |base| return base;
    }
    return s;
}

// ---------------------------------------------------------------------------
// OSV

const Vuln = struct {
    id: []const u8,
    summary: ?[]const u8 = null,
    details: []const u8 = "",
};

/// POST https://api.osv.dev/v1/query. GIT-ecosystem queries match the
/// upstream repo's tags; commit queries match any repo OSV tracks.
// ponytail: one request per dependency, sequential. Fine for typical trees
// (tens of deps); switch to /v1/querybatch if trees get into the hundreds.
// Ignores next_page_token, which OSV only sends past 1000 results.
fn queryOsv(arena: Allocator, client: *std.http.Client, query: Query) ![]const Vuln {
    var payload: Io.Writer.Allocating = .init(arena);
    switch (query) {
        .commit => |c| try payload.writer.print("{f}", .{std.json.fmt(.{ .commit = c }, .{})}),
        .tag => |t| try payload.writer.print("{f}", .{std.json.fmt(.{
            .version = t.tag,
            .package = .{ .name = t.repo, .ecosystem = "GIT" },
        }, .{})}),
    }

    var body: Io.Writer.Allocating = .init(arena);
    const res = try client.fetch(.{
        .location = .{ .url = "https://api.osv.dev/v1/query" },
        .method = .POST,
        .payload = payload.written(),
        .headers = .{ .content_type = .{ .override = "application/json" } },
        .response_writer = &body.writer,
    });
    if (res.status != .ok) return error.BadStatus;

    const parsed = try std.json.parseFromSliceLeaky(
        struct { vulns: []const Vuln = &.{} },
        arena,
        body.written(),
        .{ .ignore_unknown_fields = true },
    );
    return parsed.vulns;
}

// ---------------------------------------------------------------------------
// Tests

fn expectCommit(url: []const u8, commit: []const u8) !void {
    try std.testing.expectEqualStrings(commit, resolve(url).?.commit);
}

fn expectTag(url: []const u8, repo: []const u8, tag: []const u8) !void {
    const q = resolve(url).?.tag;
    try std.testing.expectEqualStrings(repo, q.repo);
    try std.testing.expectEqualStrings(tag, q.tag);
}

test resolve {
    // URL shapes taken from real build.zig.zon files.
    try expectTag("https://github.com/libsdl-org/SDL/archive/refs/tags/release-3.4.22.tar.gz", "https://github.com/libsdl-org/SDL", "release-3.4.22");
    try expectTag("https://github.com/libusb/libusb/archive/refs/tags/v1.0.28.zip", "https://github.com/libusb/libusb", "v1.0.28");
    try expectCommit("https://github.com/allyourcodebase/zlib/archive/4c7c61e452b5086bdf571d06b9efdc77d8124e2a.tar.gz", "4c7c61e452b5086bdf571d06b9efdc77d8124e2a");
    try expectTag("https://github.com/ibus/ibus/releases/download/1.5.32/ibus-1.5.32.tar.gz", "https://github.com/ibus/ibus", "1.5.32");
    try expectTag("https://gitlab.freedesktop.org/wayland/wayland/-/archive/1.23.1/wayland-1.23.1.tar.gz", "https://gitlab.freedesktop.org/wayland/wayland", "1.23.1");
    try expectCommit("git+https://github.com/lz4/lz4.git?ref=v1.11.1#aa4647fad575d01a874aaaadcdbe8e6a40e072f5", "aa4647fad575d01a874aaaadcdbe8e6a40e072f5");
    try expectTag("git+https://github.com/libsdl-org/SDL_ttf#release-3.2.2", "https://github.com/libsdl-org/SDL_ttf", "release-3.2.2");
    try expectTag("git+https://github.com/madler/zlib?ref=v1.3.2", "https://github.com/madler/zlib", "v1.3.2");
    try expectTag("https://codeberg.org/ziglings/exercises/archive/v0.1.tar.gz", "https://codeberg.org/ziglings/exercises", "v0.1");

    try std.testing.expect(resolve("https://sndio.org/sndio-1.10.0.tar.gz") == null);
    try std.testing.expect(resolve("https://github.com/foo/bar/archive/refs/heads/main.tar.gz") == null);
    try std.testing.expect(resolve("git+https://github.com/foo/bar") == null);
}

test parseLsRemote {
    try std.testing.expectEqualStrings("fb7fab9fa6f4869eaa8fbb97e0d593159f03ffe4", parseLsRemote(
        "98b3bf1433f8f4a29e64ca8b9bd42c58d3d1b98a\trefs/tags/openssl-3.3.2\n" ++
            "fb7fab9fa6f4869eaa8fbb97e0d593159f03ffe4\trefs/tags/openssl-3.3.2^{}\n",
    ).?);
    try std.testing.expectEqualStrings("da607da739fa6047df13e66a2af6b8bec7c2a498", parseLsRemote(
        "da607da739fa6047df13e66a2af6b8bec7c2a498\trefs/tags/v1.3.2\n",
    ).?);
    try std.testing.expect(parseLsRemote("") == null);
}

test parseManifest {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const deps = try parseManifest(arena.allocator(),
        \\.{
        \\    .name = .app,
        \\    .version = "0.1.0",
        \\    .dependencies = .{
        \\        .zlib = .{ .url = "git+https://github.com/madler/zlib#v1.2.11", .hash = "zlib-1.2.11-abc" },
        \\        .@"local-lib" = .{ .path = "libs/local" },
        \\    },
        \\    .paths = .{""},
        \\}
    );
    try std.testing.expectEqual(2, deps.len);
    try std.testing.expectEqualStrings("zlib", deps[0].name);
    try std.testing.expectEqualStrings("git+https://github.com/madler/zlib#v1.2.11", deps[0].url.?);
    try std.testing.expectEqualStrings("zlib-1.2.11-abc", deps[0].hash.?);
    try std.testing.expectEqualStrings("local-lib", deps[1].name);
    try std.testing.expectEqualStrings("libs/local", deps[1].path.?);
}
