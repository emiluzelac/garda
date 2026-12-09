/**
 * The small facts the scan form needs: which ecosystems and files Garda reads, and the upload
 * limit. Kept apart from the scanners so the explorer can load without them.
 */

/** OSV ecosystem names Garda reads. */
export type Ecosystem = 'npm' | 'PyPI' | 'Go' | 'crates.io' | 'RubyGems' | 'Packagist' | 'Maven' | 'NuGet';

export const ECOSYSTEMS: Ecosystem[] = ['npm', 'PyPI', 'Go', 'crates.io', 'RubyGems', 'Packagist', 'Maven', 'NuGet'];

/** deps.dev's name for each ecosystem it covers (Packagist is not one). */
export const DEPS_DEV_SYSTEM: Partial<Record<Ecosystem, string>> = {
  npm: 'npm',
  PyPI: 'pypi',
  Go: 'go',
  'crates.io': 'cargo',
  RubyGems: 'rubygems',
  Maven: 'maven',
  NuGet: 'nuget',
};

/** Dependency files and formats the lockfile scan reads. */
export const SUPPORTED_FILES = [
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lock',
  'package.json',
  'requirements.txt',
  'Pipfile.lock',
  'poetry.lock',
  'uv.lock',
  'go.mod',
  'Cargo.lock',
  'Cargo.toml',
  'Gemfile.lock',
  'composer.lock',
  'CycloneDX JSON',
  'SPDX JSON',
];

/** The largest dependency file a scan takes. */
export const MAX_UPLOAD_BYTES = 8 * 1024 * 1024;
