const fs = require("fs");
const path = require("path");

exports.default = async function afterPack(context) {
  if (context.electronPlatformName !== "linux") return;
  const appDir = context.appOutDir;
  const sandbox = path.join(appDir, "chrome-sandbox");
  if (fs.existsSync(sandbox)) fs.unlinkSync(sandbox);

  const exeName = context.packager.executableName;
  const binPath = path.join(appDir, exeName);
  const realBin = path.join(appDir, `${exeName}.bin`);
  if (fs.existsSync(binPath) && !fs.existsSync(realBin)) {
    fs.renameSync(binPath, realBin);
    fs.writeFileSync(
      binPath,
      `#!/bin/bash\nHERE="$(dirname "$(readlink -f "\${0}")")"\nexec "\${HERE}/${exeName}.bin" --no-sandbox "$@"\n`,
      { mode: 0o755 }
    );
  }
};
