import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
export const ROOT = join(here, '..');
export const DATA_DIR = process.env.ARGUS_DATA_DIR || join(ROOT, 'data');
export const ARTIFACT_DIR = join(DATA_DIR, 'artifacts');
export const PUBLIC_MODE = ['1', 'true', 'yes', 'on'].includes(String(process.env.ARGUS_PUBLIC || '').toLowerCase());
