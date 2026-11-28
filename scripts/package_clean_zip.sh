#!/usr/bin/env bash
# ==============================================================================
# FS-PS04: Secret-Safe Project Packaging Script
#
# Packages the project into a clean, distributable ZIP archive while strictly
# preventing sensitive environment files (.env, .env.*), private keys, secrets,
# git history, dependencies (node_modules), and build caches from being included.
#
# Safe template files like .env.example are explicitly preserved.
# ==============================================================================

set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
OUTPUT_NAME="${1:-fs-ps04-clean-${TIMESTAMP}.zip}"

# Ensure destination path is clean
if [[ "$OUTPUT_NAME" != /* ]]; then
  OUTPUT_PATH="${PROJECT_ROOT}/${OUTPUT_NAME}"
else
  OUTPUT_PATH="$OUTPUT_NAME"
fi

echo "======================================================================"
echo "FS-PS04 SECRET-SAFE PACKAGING"
echo "======================================================================"
echo "Project Directory: ${PROJECT_ROOT}"
echo "Target Archive:    ${OUTPUT_PATH}"
echo "----------------------------------------------------------------------"

# Remove pre-existing archive with identical name if present
rm -f "$OUTPUT_PATH"

# Create the archive using zip with explicit exclusions.
# Note:
# - Excludes all .env files and variants except .env.example
# - Excludes node_modules, .git, build caches, temp files, and OS files
echo "Packaging files with strict exclusion rules..."

zip -r -q "$OUTPUT_PATH" . \
  -x ".git/*" \
  -x "node_modules/*" \
  -x "*/node_modules/*" \
  -x "*/*/*/node_modules/*" \
  -x ".env" \
  -x "*/.env" \
  -x "*/*/.env" \
  -x ".env.local" \
  -x "*/.env.local" \
  -x ".env.development" \
  -x "*/.env.development" \
  -x ".env.development.local" \
  -x "*/.env.development.local" \
  -x ".env.test" \
  -x "*/.env.test" \
  -x ".env.test.local" \
  -x "*/.env.test.local" \
  -x ".env.production" \
  -x "*/.env.production" \
  -x ".env.production.local" \
  -x "*/.env.production.local" \
  -x ".env*.local" \
  -x "*/.env*.local" \
  -x "*.pem" \
  -x "*.key" \
  -x "*.id_rsa" \
  -x ".DS_Store" \
  -x "*/.DS_Store" \
  -x "*/*/.DS_Store" \
  -x "vault_storage/*" \
  -x "server/vault_storage/*" \
  -x "supabase/.branches/*" \
  -x "supabase/.temp/*" \
  -x "client/dist/*" \
  -x "server/dist/*" \
  -x "shared/dist/*" \
  -x "coverage/*" \
  -x "*/coverage/*" \
  -x "*.log" \
  -x "*.zip"

echo "Archive created: ${OUTPUT_PATH}"
echo "Running automated security & integrity verification..."

# Execute verification script against the generated ZIP
node -e "
const { execSync } = require('child_process');
const zipPath = process.argv[1];

const listing = execSync(\`zipinfo -1 \"\${zipPath}\"\`, { encoding: 'utf8' }).split('\n').filter(Boolean);

console.log(\`Archive contains \${listing.length} entries.\`);

// Forbidden patterns
const forbiddenPatterns = [
  /(^|\/)\.env$/,
  /(^|\/)\.env\.(local|development|production|test)/,
  /(^|\/)node_modules\//,
  /(^|\/)\.git\//,
  /\.pem$/,
  /\.key$/,
  /(^|\/)vault_storage\//,
  /(^|\/)\.DS_Store$/,
];

const violations = [];
for (const entry of listing) {
  for (const pattern of forbiddenPatterns) {
    if (pattern.test(entry)) {
      violations.push(entry);
      break;
    }
  }
}

if (violations.length > 0) {
  console.error('\n❌ FATAL SECURITY VIOLATION: Sensitive or excluded files found in archive:');
  violations.forEach(v => console.error('  - ' + v));
  process.exit(1);
}

// Required entries
const requiredEntries = [
  '.env.example',
  'package.json',
  'server/src/server.ts',
  'client/src/app/App.tsx',
  'shared/src/types/index.ts',
  'supabase/migrations/001_initial_schema.sql',
  'supabase/migrations/004_private_storage_setup.sql',
  'supabase/seed.sql',
];

const missing = [];
for (const req of requiredEntries) {
  if (!listing.includes(req)) {
    missing.push(req);
  }
}

if (missing.length > 0) {
  console.error('\n❌ INTEGRITY ERROR: Required source files missing from archive:');
  missing.forEach(m => console.error('  - ' + m));
  process.exit(1);
}

console.log('\n✅ SECURITY AUDIT PASSED:');
console.log('  - Zero .env files or secret variants detected.');
console.log('  - Zero node_modules or .git artifacts included.');
console.log('  - .env.example safely preserved.');
console.log('  - All critical source files and Supabase migrations intact.');
" "$OUTPUT_PATH"

echo "----------------------------------------------------------------------"
echo "PACKAGE COMPLETE & SECURE: ${OUTPUT_PATH}"
echo "======================================================================"
