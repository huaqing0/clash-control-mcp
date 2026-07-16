/**
 * Tools: clash.verge.detect
 * Returns the Verge detection result (from verge-detector).
 */

import type { VergeDetectionResult } from '../verge-detector.js';
import { redactValue } from '../redaction.js';

export function getVergeDetection(detection: VergeDetectionResult) {
  return redactValue({
    detected: detection.detected,
    appVersion: detection.appVersion,
    mihomoVersion: detection.mihomoVersion,
    executablePath: detection.executablePath,
    configRoot: detection.configRoot,
    isPortable: detection.isPortable,
    clashCore: detection.clashCore,
    unixSocket: detection.unixSocket,
    privilegedServiceInstalled: detection.privilegedServiceInstalled,
    privilegedServiceName: detection.privilegedServiceName,
    hasMultipleInstallations: detection.hasMultipleInstallations,
    compatibility: detection.compatibility,
    testedVersions: detection.testedVersions,
    minimumSupportedVersion: detection.minimumSupportedVersion,
    profilesCount: detection.profilesYaml?.items.length ?? 0,
    activeProfileUid: detection.activeProfile?.uid ?? null,
    activeProfileType: detection.activeProfile?.type ?? null,
    notes: detection.notes,
  });
}
