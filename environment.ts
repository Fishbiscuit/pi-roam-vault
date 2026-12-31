import { FileError, placedFolder, type ExecutionEnv } from "@earendil-works/pi-roam/v1/server";
import type { MachineConnector } from "@earendil-works/pi-roam/v1/server/environments";
import { workspace } from "./adapter.ts";
import { Vault } from "./contract.ts";

export const blocked = async (): Promise<never> => {
  throw new Error("Vault request refused.");
};
const ok = <T>(value: T) => ({ ok: true as const, value });
const refused = async () => ({
  ok: false as const,
  error: new FileError("permission_denied", "Vault request refused."),
});
export function emptyFolder(): ExecutionEnv {
  const resolve = async (path: string) => (path === workspace ? ok(workspace) : refused());
  return {
    id: "vault-placement",
    cwd: workspace,
    absolutePath: resolve,
    canonicalPath: resolve,
    joinPath: async (parts) => (parts.length === 1 ? resolve(parts[0]) : refused()),
    fileInfo: async (path) =>
      path === workspace
        ? ok({ path, name: "workspace", kind: "directory" as const, size: 0, mtimeMs: 0 })
        : refused(),
    exists: async (path) => (path === workspace ? ok(true) : refused()),
    listDir: async (path) => (path === workspace ? ok([]) : refused()),
    openDirReader: async (path) =>
      path === workspace
        ? ok({ next: async () => ok({ entries: [], done: true }), close: async () => {} })
        : refused(),
    readTextFile: refused,
    readBinaryFile: refused,
    readTextLines: refused,
    openBinaryReader: refused,
    openTextLineReader: refused,
    writeFile: refused,
    appendFile: refused,
    truncateFile: refused,
    flushFile: refused,
    flushDir: refused,
    renameFile: refused,
    watch: refused,
    createDir: refused,
    createTempDir: refused,
    createTempFile: refused,
    remove: refused,
    exec: blocked,
    cleanup: async () => {},
  };
}
export const connector: MachineConnector = {
  kind: Vault.name,
  async connect(_machine, ctx) {
    const env = emptyFolder();
    const home = await placedFolder(env, workspace, ctx);
    if (!home.ok) return blocked();
    return {
      host: {
        env,
        home: home.value,
        platform: "posix",
        hidden: [],
        uploads: "/disabled/uploads",
        fetch: blocked,
      },
      close() {},
    };
  },
};
