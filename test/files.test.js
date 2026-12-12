const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "publisher-files-"));
Object.assign(process.env, {
  DOMAINS: "example.test",
  LAN_HOST: "192.0.2.4",
  LAN_RANGES: "192.0.2.0/24",
  ADGUARD_URL: "http://127.0.0.1:1",
  AUTHENTIK_URL: "http://127.0.0.1:1",
  AUTHENTIK_PUBLIC_URL: "http://127.0.0.1:1",
  BASIC_AUTH_USERS: "tester",
  PUID: "1234",
  PGID: "567",
  UMASK: "0022",
});

// Windows has no getuid; give it one so it can be mocked.
if (typeof process.getuid !== "function") process.getuid = () => -1;

const { config } = require("../lib/config");
const files = require("../lib/files");

// Pretends to be root and records ownership changes instead of making them (tests don't run as root).
function asRoot(t) {
  const calls = [];
  t.mock.method(process, "getuid", () => 0);
  t.mock.method(fs, "chownSync", (p, uid, gid) => calls.push(["chown", p, uid, gid]));
  t.mock.method(fs, "chmodSync", (p, mode) => calls.push(["chmod", p, mode]));
  return calls;
}

test("PUID, PGID and UMASK come from the environment", () => {
  assert.deepStrictEqual([config.puid, config.pgid, config.umask], [1234, 567, 0o022]);
});

test("as root, a written file is handed to PUID:PGID with the umask applied", (t) => {
  const calls = asRoot(t);
  const target = path.join(dir, "site.conf");
  files.writeFile(target, "x");

  assert.strictEqual(fs.readFileSync(target, "utf-8"), "x");
  assert.deepStrictEqual(calls, [
    ["chown", target, 1234, 567],
    ["chmod", target, 0o644],
  ]);
});

test("as root, every new folder is handed over, existing ones are left alone", (t) => {
  const calls = asRoot(t);
  const deep = path.join(dir, "a", "b");
  files.mkdir(deep);

  assert.deepStrictEqual(
    calls.filter((c) => c[0] === "chown").map((c) => c[1]),
    [path.resolve(dir, "a"), path.resolve(deep)],
  );
  assert.ok(calls.filter((c) => c[0] === "chmod").every((c) => c[2] === 0o755));

  calls.length = 0;
  files.mkdir(deep);
  assert.deepStrictEqual(calls, []);
});

test("not root: files are written without ownership changes", (t) => {
  const calls = [];
  t.mock.method(process, "getuid", () => 1000);
  t.mock.method(fs, "chownSync", () => calls.push("chown"));
  t.mock.method(fs, "chmodSync", () => calls.push("chmod"));
  files.writeFile(path.join(dir, "plain.conf"), "y");

  assert.deepStrictEqual(calls, []);
});

test("bad values stop the server at start-up", () => {
  const { execFileSync } = require("child_process");
  const run = (extra) =>
    execFileSync(process.execPath, ["-e", "require('./lib/config')"], {
      cwd: path.join(__dirname, ".."),
      env: { ...process.env, ...extra },
      stdio: "pipe",
    });

  assert.throws(() => run({ UMASK: "22a" }), /UMASK must be octal/);
  assert.throws(() => run({ PUID: "nobody" }), /PUID must be a user\/group id/);
  assert.doesNotThrow(() => run({ PUID: "", PGID: "", UMASK: "002" }));
});
