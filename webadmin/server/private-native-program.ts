import { execFile } from "node:child_process";

// For fixed, trusted local program paths and arguments. Put request secrets
// in the owned input buffer, never in the process arguments or environment.
export function invokePrivateProgram(executable: string, args: readonly string[], input: Buffer,
  timeout: number, maxOutput: number, signal?: AbortSignal): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    let inputFailed = false;
    try {
      const child = execFile(executable, [...args], {
        timeout, maxBuffer: maxOutput, encoding: "buffer", windowsHide: true, signal,
        env: process.platform === "win32" ? { SystemRoot: process.env.SystemRoot } : undefined,
      }, (error, stdout, stderr) => {
        input.fill(0);
        stderr.fill(0);
        if (error || inputFailed) {
          stdout.fill(0);
          reject(Error("native_helper_unavailable"));
        } else resolve(stdout);
      });
      if (!child.stdin) {
        inputFailed = true;
        child.kill();
        return;
      }
      child.stdin.once("error", () => { inputFailed = true; });
      child.stdin.end(input, () => { input.fill(0); });
    } catch {
      input.fill(0);
      reject(Error("native_helper_unavailable"));
    }
  });
}
