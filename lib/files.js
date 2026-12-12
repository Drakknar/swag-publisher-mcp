const fs = require("fs");
const path = require("path");
const { config } = require("./config");

// Everything this server writes lands on unRAID shares, where files belong to PUID:PGID (99:100 = nobody:users)
// with UMASK 0002, like the linuxserver containers. The process runs as root, so new files would otherwise be
// root:root 0644 and the user could no longer edit them over SMB.
const isRoot = () => typeof process.getuid === "function" && process.getuid() === 0;

function own(target, mode) {
  if (!isRoot()) {
    return; // only root can give a file away; the umask still applies
  }

  fs.chownSync(target, config.puid, config.pgid);
  fs.chmodSync(target, mode & ~config.umask);
}

// Also hands over an existing file, so a rewrite fixes one that an older version left as root.
function writeFile(target, text) {
  fs.writeFileSync(target, text);
  own(target, 0o666);
}

function mkdir(dir) {
  const first = fs.mkdirSync(dir, { recursive: true });

  if (!first) {
    return; // already there
  }

  // Every folder created: the first new one, then each one below it down to dir.
  let p = path.resolve(first.replace(/^\\\\\?\\/, "")); // Windows answers with a \\?\ long-path prefix
  const rest = path.relative(p, path.resolve(dir));

  if (rest.startsWith("..") || path.isAbsolute(rest)) {
    own(dir, 0o777); // shouldn't happen; at least the folder asked for
    return;
  }

  own(p, 0o777);

  for (const part of rest.split(path.sep).filter(Boolean)) {
    p = path.join(p, part);
    own(p, 0o777);
  }
}

module.exports = { writeFile, mkdir };
