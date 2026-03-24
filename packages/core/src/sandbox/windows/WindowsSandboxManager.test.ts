/**
 * @license
 * Copyright 2026 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { WindowsSandboxManager } from './WindowsSandboxManager.js';
import type { SandboxRequest } from '../../services/sandboxManager.js';
import { spawnAsync } from '../../utils/shell-utils.js';

vi.mock('../../utils/shell-utils.js', () => ({
  spawnAsync: vi.fn(),
}));

describe('WindowsSandboxManager', () => {
  let manager: WindowsSandboxManager;
  let testCwd: string;

  beforeEach(() => {
    vi.spyOn(os, 'platform').mockReturnValue('win32');
    vi.spyOn(fs.promises, 'stat').mockResolvedValue({} as fs.Stats);
    testCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'gemini-cli-test-'));
    manager = new WindowsSandboxManager({ workspace: testCwd });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    fs.rmSync(testCwd, { recursive: true, force: true });
  });

  describe('Command Preparation', () => {
    it('should prepare a GeminiSandbox.exe command', async () => {
      const req: SandboxRequest = {
        command: 'whoami',
        args: ['/groups'],
        cwd: testCwd,
        env: { TEST_VAR: 'test_value' },
        policy: {
          networkAccess: false,
        },
      };

      const result = await manager.prepareCommand(req);

      expect(result.program).toContain('GeminiSandbox.exe');
      expect(result.args).toEqual(['0', testCwd, 'whoami', '/groups']);
    });
  });

  describe('Network Access', () => {
    it('should handle networkAccess from config', async () => {
      const req: SandboxRequest = {
        command: 'whoami',
        args: [],
        cwd: testCwd,
        env: {},
        policy: {
          networkAccess: true,
        },
      };

      const result = await manager.prepareCommand(req);
      expect(result.args[0]).toBe('1');
    });
  });

  describe('File System Access', () => {
    describe('Governance Files', () => {
      it('should ensure governance files exist', async () => {
        const req: SandboxRequest = {
          command: 'test',
          args: [],
          cwd: testCwd,
          env: {},
        };

        await manager.prepareCommand(req);

        expect(fs.existsSync(path.join(testCwd, '.gitignore'))).toBe(true);
        expect(fs.existsSync(path.join(testCwd, '.geminiignore'))).toBe(true);
        expect(fs.existsSync(path.join(testCwd, '.git'))).toBe(true);
        expect(fs.lstatSync(path.join(testCwd, '.git')).isDirectory()).toBe(
          true,
        );
      });
    });

    describe('Allowed Paths', () => {
      it('should grant Low Integrity access to the workspace and allowed paths', async () => {
        const req: SandboxRequest = {
          command: 'test',
          args: [],
          cwd: testCwd,
          env: {},
          policy: {
            allowedPaths: ['/test/allowed1'],
          },
        };

        await manager.prepareCommand(req);

        expect(spawnAsync).toHaveBeenCalledWith('icacls', [
          path.resolve('/test/workspace'),
          '/setintegritylevel',
          'Low',
        ]);

        expect(spawnAsync).toHaveBeenCalledWith('icacls', [
          path.resolve('/test/allowed1'),
          '/setintegritylevel',
          'Low',
        ]);
      });
    });

    describe('Forbidden Paths', () => {
      it('applies icacls deny to forbiddenPaths', async () => {
        const req: SandboxRequest = {
          command: 'echo',
          args: ['hello'],
          cwd: testCwd,
          env: {},
          policy: {
            forbiddenPaths: ['/test/forbidden1'],
          },
        };

        await manager.prepareCommand(req);

        expect(spawnAsync).toHaveBeenCalledWith('icacls', [
          path.resolve('/test/forbidden1'),
          '/deny',
          '*S-1-16-4096:(OI)(CI)(F)',
        ]);
      });

      it('prioritizes forbiddenPaths over allowedPaths by applying an explicit deny', async () => {
        const conflictPath = '/test/conflict_path';
        const req: SandboxRequest = {
          command: 'echo',
          args: ['hello'],
          cwd: testCwd,
          env: {},
          policy: {
            allowedPaths: [conflictPath],
            forbiddenPaths: [conflictPath],
          },
        };

        await manager.prepareCommand(req);

        // Should grant allow
        expect(spawnAsync).toHaveBeenCalledWith('icacls', [
          path.resolve(conflictPath),
          '/setintegritylevel',
          'Low',
        ]);

        // Should also apply deny, which always overrides allow in Windows ACLs
        expect(spawnAsync).toHaveBeenCalledWith('icacls', [
          path.resolve(conflictPath),
          '/deny',
          '*S-1-16-4096:(OI)(CI)(F)',
        ]);
      });

      it('throws an error if icacls deny fails', async () => {
        vi.mocked(spawnAsync).mockImplementation((command, args) => {
          if (command === 'icacls' && args.includes('/deny')) {
            return Promise.reject(new Error('icacls failed'));
          }
          return Promise.resolve({ stdout: '', stderr: '' });
        });

        const req: SandboxRequest = {
          command: 'echo',
          args: ['hello'],
          cwd: testCwd,
          env: {},
          policy: {
            forbiddenPaths: ['/test/forbidden1'],
          },
        };

        await expect(manager.prepareCommand(req)).rejects.toThrow(
          'Failed to deny access to forbidden path',
        );
      });
    });
  });

  describe('Environment Sanitization', () => {
    it('should sanitize environment variables', async () => {
      const req: SandboxRequest = {
        command: 'test',
        args: [],
        cwd: testCwd,
        env: {
          API_KEY: 'secret',
          PATH: '/usr/bin',
        },
        policy: {
          sanitizationConfig: {
            allowedEnvironmentVariables: ['PATH'],
            blockedEnvironmentVariables: ['API_KEY'],
            enableEnvironmentVariableRedaction: true,
          },
        },
      };

      const result = await manager.prepareCommand(req);
      expect(result.env['PATH']).toBe('/usr/bin');
      expect(result.env['API_KEY']).toBeUndefined();
    });
  });
});
