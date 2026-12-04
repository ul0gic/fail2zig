/** Product release metadata. Documentation content is imported from the engine repository. */
export const ENGINE_VERSION = '0.4.11';
export const ENGINE_RELEASE_DATE = '2026-11-17';
export const ENGINE_RELEASE_URL = `https://github.com/ul0gic/fail2zig/releases/tag/v${ENGINE_VERSION}`;

/** Releases below this are retired: downloads and tags removed, no install or rollback target. */
export const MINIMUM_SUPPORTED_VERSION = '0.4.7';

/** Keep the documentation target separate so future previews cannot relabel a release. */
export const DOCS_TARGET_VERSION = '0.4.11';
export const DOCS_IS_PREVIEW = DOCS_TARGET_VERSION.localeCompare(ENGINE_VERSION, 'en', { numeric: true }) > 0;
