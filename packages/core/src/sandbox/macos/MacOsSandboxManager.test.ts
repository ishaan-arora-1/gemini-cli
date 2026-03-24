/**
 * @license
 * Copyright 2026 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { MacOsSandboxManager } from './MacOsSandboxManager.js';
import type { ExecutionPolicy } from '../../services/sandboxManager.js';
import * as fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

vi.mock('../../utils/shell-utils.js', () => ({
  initializeShellParsers: vi.fn(() => Promise.resolve()),
  stripShellWrapper: vi.fn((cmd) => cmd),
  getCommandRoots: vi.fn(() => []),
  splitCommands: vi.fn(() => []),
}));

vi.mock('node:fs', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs')>();
  return {
    ...actual,
    mkdtempSync: vi.fn((p) => p + 'abc'),
    existsSync: vi.fn(() => true),
    mkdirSync: vi.fn(),
    rmSync: vi.fn(),
    realpathSync: vi.fn((p) => p),
    lstatSync: vi.fn((p) => ({
      isDirectory: () => p.includes('.git') || p.includes('allowed'),
      isFile: () => !p.includes('.git') && !p.includes('allowed'),
    })),
    promises: {
      realpath: vi.fn((p) => Promise.resolve(p)),
      stat: vi.fn(),
      readFile: vi.fn(),
      writeFile: vi.fn(),
    },
  };
});

vi.mock('node:fs/promises', async () => {
  const fsMock = await vi.importMock<typeof import('node:fs')>('node:fs');
  return fsMock.promises;
});

describe('MacOsSandboxManager', () => {
  let mockWorkspace: string;
  let mockAllowedPaths: string[];
  const mockNetworkAccess = true;

  let mockPolicy: ExecutionPolicy;
  let manager: MacOsSandboxManager;

  beforeEach(() => {
    vi.mocked(fs.mkdtempSync).mockReturnValue('/tmp/gemini-cli-macos-test-abc');
    vi.mocked(fs.existsSync).mockReturnValue(false);

    mockWorkspace = fs.mkdtempSync(
      path.join(os.tmpdir(), 'gemini-cli-macos-test-'),
    );
    mockAllowedPaths = [
      path.join(os.tmpdir(), 'gemini-cli-macos-test-allowed'),
    ];
    if (!fs.existsSync(mockAllowedPaths[0])) {
      fs.mkdirSync(mockAllowedPaths[0]);
    }

    mockPolicy = {
      allowedPaths: mockAllowedPaths,
      networkAccess: mockNetworkAccess,
    };

    manager = new MacOsSandboxManager({ workspace: mockWorkspace });
    // Mock realpath to just return the path for testing
    vi.mocked(fs.promises.realpath).mockImplementation((p) =>
      Promise.resolve(p as string),
    );
    vi.mocked(fs.realpathSync).mockImplementation((p) => p as string);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('Command Preparation', () => {
    it('should build a strict allowlist profile allowing the workspace via param', async () => {
      const result = await manager.prepareCommand({
        command: 'echo',
        args: ['hello'],
        cwd: mockWorkspace,
        env: {},
        policy: { networkAccess: false },
      });

      expect(result.program).toBe('/usr/bin/sandbox-exec');
      const profile = result.args[1];
      expect(profile).toContain('(version 1)');
      expect(profile).toContain('(deny default)');
      expect(profile).toContain('(allow process-exec)');
      expect(profile).toContain('(subpath (param "WORKSPACE"))');
      expect(profile).not.toContain('(allow network*)');

      expect(result.args).toContain('-D');
      expect(result.args).toContain(`WORKSPACE=${mockWorkspace}`);
      expect(result.args).toContain(`TMPDIR=${os.tmpdir()}`);

      // Governance files should be protected
      expect(profile).toContain(
        '(deny file-write* (literal (param "GOVERNANCE_FILE_0")))',
      );
    });

    it('should format the executable and arguments correctly for sandbox-exec', async () => {
      const result = await manager.prepareCommand({
        command: 'echo',
        args: ['hello'],
        cwd: mockWorkspace,
        env: {},
        policy: mockPolicy,
      });

      expect(result.program).toBe('/usr/bin/sandbox-exec');
      expect(result.args.slice(-3)).toEqual(['--', 'echo', 'hello']);
    });

    it('should correctly pass through the cwd to the resulting command', async () => {
      const result = await manager.prepareCommand({
        command: 'echo',
        args: ['hello'],
        cwd: '/test/different/cwd',
        env: {},
        policy: mockPolicy,
      });

      expect(result.cwd).toBe('/test/different/cwd');
    });
  });

  describe('Network Access', () => {
    it('should allow network when networkAccess is true in policy', async () => {
      const result = await manager.prepareCommand({
        command: 'curl',
        args: ['example.com'],
        cwd: mockWorkspace,
        env: {},
        policy: { networkAccess: true },
      });

      const profile = result.args[1];
      expect(profile).toContain('(allow network*)');
    });
  });

  describe('File System Access', () => {
    describe('Allowed Paths', () => {
      it('should parameterize allowed paths and normalize them', async () => {
        vi.mocked(fs.promises.realpath).mockImplementation((p) => {
          if (p === '/test/symlink') return Promise.resolve('/test/real_path');
          return Promise.resolve(p as string);
        });

        const result = await manager.prepareCommand({
          command: 'ls',
          args: ['/custom/path1'],
          cwd: mockWorkspace,
          env: {},
          policy: {
            allowedPaths: ['/custom/path1', '/test/symlink'],
          },
        });

        const profile = result.args[1];
        expect(profile).toContain('(subpath (param "ALLOWED_PATH_0"))');
        expect(profile).toContain('(subpath (param "ALLOWED_PATH_1"))');

        expect(result.args).toContain('-D');
        expect(result.args).toContain('ALLOWED_PATH_0=/custom/path1');
        expect(result.args).toContain('ALLOWED_PATH_1=/test/real_path');
      });
    });

    describe('Forbidden Paths', () => {
      it('should generate deny rules for forbiddenPaths', async () => {
        vi.mocked(fs.promises.realpath).mockImplementation((p) => {
          if (p === '/test/symlink') return Promise.resolve('/test/real_path');
          return Promise.resolve(p as string);
        });

        const result = await manager.prepareCommand({
          command: 'echo',
          args: ['hello'],
          cwd: mockWorkspace,
          env: {},
          policy: {
            forbiddenPaths: ['/custom/path1', '/test/symlink'],
          },
        });

        const profile = result.args[1];
        expect(profile).toContain(
          '(deny file-read* file-write* (subpath (param "FORBIDDEN_PATH_0")))',
        );
        expect(profile).toContain(
          '(deny file-read* file-write* (subpath (param "FORBIDDEN_PATH_1")))',
        );

        expect(result.args).toContain('-D');
        expect(result.args).toContain('FORBIDDEN_PATH_0=/custom/path1');
        expect(result.args).toContain('FORBIDDEN_PATH_1=/test/real_path');
      });

      it('should prioritize forbiddenPaths over allowedPaths by placing deny rules after allow rules', async () => {
        const result = await manager.prepareCommand({
          command: 'echo',
          args: ['hello'],
          cwd: mockWorkspace,
          env: {},
          policy: {
            allowedPaths: ['/test/conflict_path'],
            forbiddenPaths: ['/test/conflict_path'],
          },
        });

        const profile = result.args[1];
        const allowIndex = profile.indexOf(
          '(allow file-read* file-write* (subpath (param "ALLOWED_PATH_0")))',
        );
        const denyIndex = profile.indexOf(
          '(deny file-read* file-write* (subpath (param "FORBIDDEN_PATH_0")))',
        );

        expect(allowIndex).toBeGreaterThan(-1);
        expect(denyIndex).toBeGreaterThan(-1);
        expect(denyIndex).toBeGreaterThan(allowIndex); // Deny must come after allow to override it
      });
    });
  });

  describe('Environment Sanitization', () => {
    it('should apply environment sanitization via the default mechanisms', async () => {
      const result = await manager.prepareCommand({
        command: 'echo',
        args: ['hello'],
        cwd: mockWorkspace,
        env: {
          SAFE_VAR: '1',
          GITHUB_TOKEN: 'sensitive',
        },
        policy: mockPolicy,
      });

      expect(result.env['SAFE_VAR']).toBe('1');
      expect(result.env['GITHUB_TOKEN']).toBeUndefined();
    });
  });
});
