/**
 * Atomic File Write Utility.
 *
 * Per Codex remediation task P0-8:
 *   Never write directly to the target file with writeFileSync(targetFile, ...).
 *   All config writes must go through atomic write: temp file -> fsync ->
 *   verify -> rename -> fsync dir, so that on any failure the original file
 *   remains byte-for-byte unchanged.
 *
 * Flow:
 *   1. Create temp file in the same directory as the target
 *      (targetPath + '.tmp.' + random)
 *   2. Preserve permissions from the original file (if it exists)
 *   3. Write content completely (loop until all bytes flushed)
 *   4. fsync the file descriptor
 *   5. Verify content hash and YAML validity
 *   6. Atomic rename temp -> target
 *   7. fsync the parent directory (macOS/Linux)
 *
 * Any failure removes the temp file and leaves the original untouched.
 */

import {
  openSync,
  writeSync,
  closeSync,
  fsyncSync,
  renameSync,
  unlinkSync,
  statSync,
  chmodSync,
  readFileSync,
  existsSync,
} from 'node:fs';
import { dirname } from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import * as yaml from 'yaml';
import { ErrorCode, ClashControlMcpError, normalizeError } from './errors.js';

/**
 * Compute the SHA-256 hex digest of a Buffer.
 */
function sha256Hex(buffer: Buffer): string {
  return createHash('sha256').update(buffer).digest('hex');
}

/**
 * Generate a random suffix for the temp file name.
 */
function randomSuffix(): string {
  return `${Date.now().toString(36)}${randomBytes(8).toString('hex')}`;
}

/**
 * Atomically write `content` to `targetPath`.
 *
 * The write is atomic: either the target file is fully replaced with the new
 * content, or it is left completely unchanged. No partial writes are ever
 * visible to readers of the target file.
 *
 * Steps:
 * 1. Create a temp file in the same directory as the target
 * 2. Write content and fsync to disk
 * 3. Preserve the original file's permissions (if it existed)
 * 4. Verify the written content matches by hash and is valid YAML
 * 5. Atomically rename temp -> target
 * 6. fsync the parent directory on macOS/Linux for crash durability
 *
 * Uses synchronous Node.js fs APIs because this is called inside a config
 * transaction that requires strict ordering (no interleaved async writes).
 *
 * @param targetPath - Absolute path to the target file
 * @param content - String content to write (expected to be valid YAML)
 * @throws {ClashControlMcpError} on any failure; temp file is cleaned up
 *   and the original file is left byte-for-byte unchanged.
 */
export async function atomicWriteFile(
  targetPath: string,
  content: string
): Promise<void> {
  // Temp file lives in the same directory as the target so that rename is
  // guaranteed to be atomic (same filesystem).
  const tmpPath = `${targetPath}.tmp.${randomSuffix()}`;
  let fd: number | null = null;

  try {
    // 1. Capture original file permissions if the target already exists
    let originalMode: number | null = null;
    if (existsSync(targetPath)) {
      const stat = statSync(targetPath);
      originalMode = stat.mode & 0o7777;
    }

    // 2. Create and open the temp file (owner-only: 0600)
    fd = openSync(tmpPath, 'wx', 0o600);

    // 3. Write content completely - loop until all bytes are flushed.
    //    writeSync may return fewer bytes than requested, so we must loop.
    const buffer = Buffer.from(content, 'utf-8');
    const expectedHash = sha256Hex(buffer);
    let written = 0;
    while (written < buffer.length) {
      written += writeSync(fd, buffer, written, buffer.length - written);
    }

    // 4. fsync to flush kernel buffers to disk
    fsyncSync(fd);

    // 5. Close the file descriptor
    closeSync(fd);
    fd = null;

    // 6. Preserve original file permissions (chmod on the temp file)
    if (originalMode !== null) {
      chmodSync(tmpPath, originalMode);
    }

    // 7. Verify content hash - read back the temp file and compare hashes.
    //    This catches silent corruption between write and disk.
    const readBackBuffer = readFileSync(tmpPath);
    const actualHash = sha256Hex(readBackBuffer);

    if (actualHash !== expectedHash) {
      throw new ClashControlMcpError(
        ErrorCode.TRANSACTION_FAILED,
        'Atomic write verification failed: content hash mismatch after write',
        false
      );
    }

    // 8. Verify YAML validity of the written content.
    //    Ensures we never atomically replace the config with unparseable YAML.
    try {
      yaml.parse(readBackBuffer.toString('utf-8'));
    } catch (err) {
      throw new ClashControlMcpError(
        ErrorCode.CONFIG_PARSE_ERROR,
        `Atomic write verification failed: written content is not valid YAML: ${normalizeError(err)}`,
        false
      );
    }

    // 9. Atomic rename: temp -> target
    renameSync(tmpPath, targetPath);

    // 10. fsync the parent directory (macOS/Linux) for crash durability.
    //     On Windows, directory fsync via openSync(dir, 'r') is not supported;
    //     the rename itself was already atomic.
    if (process.platform !== 'win32') {
      const dirPath = dirname(targetPath);
      let dirFd: number | null = null;
      try {
        dirFd = openSync(dirPath, 'r');
        fsyncSync(dirFd);
      } catch {
        // Directory fsync may fail on some filesystems (network mounts,
        // tmpfs). Non-fatal: the rename was atomic and the file content
        // was already fsynced.
      } finally {
        if (dirFd !== null) {
          try {
            closeSync(dirFd);
          } catch {
            // Ignore close errors on the directory fd
          }
        }
      }
    }
  } catch (err) {
    // --- Failure recovery: clean up temp file, leave original untouched ---

    // Close the fd if it's still open
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // fd may already be closed; ignore
      }
    }

    // Remove the temp file (best-effort)
    try {
      if (existsSync(tmpPath)) {
        unlinkSync(tmpPath);
      }
    } catch {
      // Best-effort cleanup; the temp file may be left behind but the
      // original file is unchanged.
    }

    // Re-throw ClashControlMcpError as-is, wrap unknown errors
    if (err instanceof ClashControlMcpError) {
      throw err;
    }
    throw new ClashControlMcpError(
      ErrorCode.TRANSACTION_FAILED,
      `Atomic write failed: ${normalizeError(err)}`,
      false
    );
  }
}

/**
 * Verify that a file's content matches the expected content exactly.
 *
 * Reads the file and performs a byte-for-byte comparison. Used to confirm
 * that an atomic write (or rollback) left the expected content in place.
 *
 * @param filePath - Path to the file to verify
 * @param expectedContent - The expected string content
 * @returns true if the file content matches exactly, false otherwise
 *   (including when the file does not exist or cannot be read)
 */
export function verifyFileContent(
  filePath: string,
  expectedContent: string
): boolean {
  try {
    const actual = readFileSync(filePath, 'utf-8');
    return actual === expectedContent;
  } catch {
    return false;
  }
}
