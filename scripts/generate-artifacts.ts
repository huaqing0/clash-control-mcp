/**
 * Generate stage artifacts: ENVIRONMENT-REPORT data, SETTINGS-DISCOVERY data.
 * Run: npx tsx scripts/generate-artifacts.ts
 */

import { writeFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));

async function main() {
  const { detectVerge } = await import('../src/verge-detector.js');
  const { discoverSettings } = await import('../src/settings-discovery.js');

  const detection = detectVerge();
  const settings = await discoverSettings(detection);

  // Write settings-discovery.json
  const settingsPath = resolve(__dirname, '..', 'settings-discovery.json');
  writeFileSync(settingsPath, JSON.stringify(settings, null, 2));
  console.log(`Settings discovery written to: ${settingsPath}`);
  console.log(`  Total present: ${settings.totalPresent}, Unknown: ${settings.totalUnknown}, Profile: ${settings.totalProfileSettings}`);
  console.log(`  Mapping complete: ${settings.mappingComplete}`);

  // Write environment report data
  const envData = {
    timestamp: new Date().toISOString(),
    platform: process.platform,
    verge: {
      detected: detection.detected,
      appVersion: detection.appVersion,
      executablePath: detection.executablePath,
      configRoot: detection.configRoot,
      isPortable: detection.isPortable,
      clashCore: detection.clashCore,
      unixSocket: detection.unixSocket,
      privilegedServiceInstalled: detection.privilegedServiceInstalled,
      privilegedServiceName: detection.privilegedServiceName,
      compatibility: detection.compatibility,
      testedVersions: detection.testedVersions,
      minimumSupportedVersion: detection.minimumSupportedVersion,
      hasMultipleInstallations: detection.hasMultipleInstallations,
    },
    profiles: {
      current: detection.profilesYaml?.current ?? null,
      count: detection.profilesYaml?.items.length ?? 0,
      activeProfile: detection.activeProfile
        ? {
            uid: detection.activeProfile.uid,
            type: detection.activeProfile.type,
            name: detection.activeProfile.name,
            file: detection.activeProfile.file,
            hasUrl: !!detection.activeProfile.url,
            option: detection.activeProfile.option,
          }
        : null,
    },
    configPaths: {
      vergeYamlPath: detection.vergeYamlPath,
      generatedConfigPath: detection.generatedConfigPath,
      configYamlPath: detection.configYamlPath,
      activeProfilePath: detection.activeProfilePath,
    },
    notes: detection.notes,
  };

  // Write environment report JSON (the .md is written separately with formatted content)
  const envJsonPath = resolve(__dirname, '..', 'ENVIRONMENT-REPORT.json');
  writeFileSync(envJsonPath, JSON.stringify(envData, null, 2));
  console.log(`Environment report data written to: ${envJsonPath}`);
}

main().catch(console.error);
