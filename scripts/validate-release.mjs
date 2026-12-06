// Fails (exit 1) when version, branding or stable-identity metadata are inconsistent.
//   node scripts/validate-release.mjs [--brand brand/test-alt.json] [--require-stable]
import { readFileSync, existsSync } from 'node:fs';
import { join, dirname, resolve as resolvePath } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const argBrand = process.argv.indexOf('--brand');
const brandFile = argBrand > 0 ? process.argv[argBrand + 1] : process.env.BRAND_FILE || 'brand/brand.json';
const read = p => readFileSync(join(root, p), 'utf8');
const errors = [];
const check = (ok, msg) => { if (!ok) errors.push(msg); };

const pkg = JSON.parse(read('package.json'));
const brand = JSON.parse(readFileSync(resolvePath(root, brandFile), 'utf8'));
const canonical = JSON.parse(read('brand/brand.json'));
const conf = JSON.parse(read('src-tauri/tauri.conf.json'));
const cargoVersion = read('src-tauri/Cargo.toml').match(/^version = "([^"]+)"/m)?.[1];
const release = JSON.parse(read('release.json'));
const v = pkg.version;

const preMatch = v.match(/^(\d+)\.(\d+)\.(\d+)-rc\.(\d+)$/);
check(/^\d+\.\d+\.\d+$/.test(v) || !!preMatch, `package.json version "${v}" must be MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH-rc.N`);
if (preMatch) {
  check(release.channel !== 'stable', `pre-release version ${v} cannot be published on the stable channel`);
  const msi = `${preMatch[1]}.${preMatch[2]}.${preMatch[3]}.${preMatch[4]}`;
  check(conf.bundle?.windows?.wix?.version === msi, `tauri.conf.json bundle.windows.wix.version must be ${msi} for ${v} (run npm run brand:apply)`);
} else {
  check(!conf.bundle?.windows?.wix?.version, 'bundle.windows.wix.version must be unset for a final version (run npm run brand:apply)');
}
check(cargoVersion === v, `Cargo.toml version ${cargoVersion} != package.json ${v} (run npm run brand:apply)`);
check(conf.version === v, `tauri.conf.json version ${conf.version} != package.json ${v} (run npm run brand:apply)`);
check(['dev', 'rc', 'stable'].includes(release.channel), `release.json channel "${release.channel}" must be dev, rc or stable`);
if (process.argv.includes('--require-stable')) {
  check(release.channel === 'stable', `channel is "${release.channel}", stable required`);
  check(!v.includes('-'), `version ${v} is a pre-release; stable requires a final version`);
}

check(conf.productName === brand.displayName, `tauri.conf.json productName "${conf.productName}" != brand displayName "${brand.displayName}"`);
check(conf.app.windows[0].title === brand.displayName, 'window title does not match brand displayName');
check(conf.bundle.publisher === brand.publisher, 'bundle publisher does not match brand');
check(conf.bundle.copyright === brand.copyright, 'bundle copyright does not match brand');
check(read('index.html').includes(`<title>${brand.displayName}</title>`), 'index.html <title> does not match brand displayName');
const gen = existsSync(join(root, 'src/brand.generated.ts')) ? read('src/brand.generated.ts') : '';
check(gen.includes(`"displayName": ${JSON.stringify(brand.displayName)}`), 'src/brand.generated.ts is stale (run npm run brand:apply)');

// Stable identity: must equal the canonical identity and the constants compiled into the backend.
for (const k of Object.keys(canonical.identity)) check(brand.identity?.[k] === canonical.identity[k], `identity.${k} drifted from the stable identity`);
check(conf.identifier === canonical.identity.bundleIdentifier, `tauri identifier ${conf.identifier} != stable ${canonical.identity.bundleIdentifier}`);
check(read('src-tauri/src/credentials.rs').includes(`pub const SERVICE: &str = "${canonical.identity.credentialService}";`), 'Credential Manager service constant does not match identity.credentialService');
check(read('src-tauri/src/storage.rs').includes(`d.push("${canonical.identity.dataDirName}")`), 'data directory constant does not match identity.dataDirName');
check(read('src-tauri/Cargo.toml').match(/^name = "([^"]+)"/m)?.[1] === canonical.identity.binaryName, 'Cargo package name does not match identity.binaryName');

if (errors.length) {
  console.error(`Release validation FAILED (${errors.length}):\n - ${errors.join('\n - ')}`);
  process.exit(1);
}
console.log(`Release validation OK: "${brand.displayName}" ${v} channel=${release.channel} identity=${canonical.identity.bundleIdentifier}`);
