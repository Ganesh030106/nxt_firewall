import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.dirname(fileURLToPath(import.meta.url));
const backendDir = path.join(rootDir, "backend");
const frontendDir = path.join(rootDir, "frontend");
const isWin = process.platform === "win32";

const venvPython = isWin
  ? path.join(backendDir, "venv", "Scripts", "python.exe")
  : path.join(backendDir, "venv", "bin", "python");

const pythonCmd = fs.existsSync(venvPython)
  ? venvPython
  : isWin
    ? "python"
    : "python3";

const COLORS = {
  reset: "\x1b[0m",
  backend: "\x1b[36m",
  frontend: "\x1b[35m",
};

function prefixStream(stream, label, color, target) {
  let buffer = "";
  stream.on("data", (chunk) => {
    buffer += chunk.toString();
    const lines = buffer.split(/\r?\n/);
    buffer = lines.pop() ?? "";
    for (const line of lines) {
      target.write(`${color}[${label}]${COLORS.reset} ${line}\n`);
    }
  });
  stream.on("end", () => {
    if (buffer.length > 0) {
      target.write(`${color}[${label}]${COLORS.reset} ${buffer}\n`);
    }
  });
}

function killTree(child) {
  if (!child || child.exitCode !== null || !child.pid) return;
  if (isWin) {
    spawnSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], {
      stdio: "ignore",
    });
  } else {
    try {
      process.kill(-child.pid, "SIGTERM");
    } catch {
      child.kill("SIGTERM");
    }
  }
}

const backend = spawn(pythonCmd, ["-u", "app.py"], {
  cwd: backendDir,
  env: { ...process.env, PYTHONIOENCODING: "utf-8" },
  stdio: ["inherit", "pipe", "pipe"],
  detached: !isWin,
});

const frontend = spawn("npm", ["run", "dev"], {
  cwd: frontendDir,
  env: process.env,
  shell: isWin,
  stdio: ["inherit", "pipe", "pipe"],
  detached: !isWin,
});

prefixStream(backend.stdout, "backend", COLORS.backend, process.stdout);
prefixStream(backend.stderr, "backend", COLORS.backend, process.stderr);
prefixStream(frontend.stdout, "frontend", COLORS.frontend, process.stdout);
prefixStream(frontend.stderr, "frontend", COLORS.frontend, process.stderr);

let shuttingDown = false;
function shutdown(exitCode = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  killTree(backend);
  killTree(frontend);
  process.exit(exitCode);
}

process.on("SIGINT", () => shutdown(0));
process.on("SIGTERM", () => shutdown(0));

backend.on("exit", (code) => {
  if (!shuttingDown) {
    console.error(`[backend] exited with code ${code ?? 0}`);
    shutdown(code ?? 0);
  }
});

frontend.on("exit", (code) => {
  if (!shuttingDown) {
    console.error(`[frontend] exited with code ${code ?? 0}`);
    shutdown(code ?? 0);
  }
});
