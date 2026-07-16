/**
 * Tools: clash.profiles.list, clash.profiles.inspect
 * List Verge profiles or inspect a specific profile.
 */

import type { VergeDetectionResult } from '../verge-detector.js';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as yaml from 'yaml';
import { redactValue } from '../redaction.js';
import { normalizeError } from '../errors.js';
import { paginateItems } from '../payload.js';
import type { PaginatedResult, PaginationParams } from '../mihomo/types.js';

export interface ProfileSummary {
  uid: string;
  type: string;
  name: string | null;
  file: string;
  isActive: boolean;
  updated?: number;
  hasUrl: boolean;
  hasMerge: boolean;
  hasScript: boolean;
  hasRules: boolean;
  hasProxies: boolean;
  hasGroups: boolean;
}

export function listProfiles(
  detection: VergeDetectionResult,
  params: PaginationParams = {}
): PaginatedResult<ProfileSummary> {
  if (!detection.profilesYaml) return { total: 0, returned: 0, items: [] };

  const summaries = detection.profilesYaml.items.map((item) => ({
    uid: item.uid,
    type: item.type,
    name: item.name,
    file: item.file,
    isActive: item.uid === detection.profilesYaml!.current,
    updated: item.updated,
    hasUrl: !!item.url,
    hasMerge: !!item.option?.merge,
    hasScript: !!item.option?.script,
    hasRules: !!item.option?.rules,
    hasProxies: !!item.option?.proxies,
    hasGroups: !!item.option?.groups,
  }));
  return paginateItems(summaries, params, (profile, filter) =>
    [profile.uid, profile.type, profile.name ?? ''].some((value) => value.toLowerCase().includes(filter))
  );
}

export async function inspectProfile(
  detection: VergeDetectionResult,
  uid: string
): Promise<Record<string, unknown> | null> {
  if (!detection.profilesYaml || !detection.configRoot) return null;

  const profile = detection.profilesYaml.items.find((item) => item.uid === uid);
  if (!profile) return null;

  const profilePath = join(detection.configRoot, 'profiles', profile.file);
  try {
    const content = readFileSync(profilePath, 'utf-8');
    const config = yaml.parse(content);

    const result: Record<string, unknown> = {
      uid: profile.uid,
      type: profile.type,
      name: profile.name,
      file: profile.file,
      isActive: profile.uid === detection.profilesYaml.current,
      path: profilePath,
      configKeys: config ? Object.keys(config) : [],
      summary: config
        ? {
            mode: config.mode,
            'mixed-port': config['mixed-port'],
            'allow-lan': config['allow-lan'],
            'log-level': config['log-level'],
            ipv6: config.ipv6,
            hasTun: !!config.tun,
            hasDns: !!config.dns,
            proxyCount: config.proxies?.length ?? 0,
            groupCount: config['proxy-groups']?.length ?? 0,
            ruleCount: config.rules?.length ?? 0,
          }
        : null,
    };

    return redactValue(result) as Record<string, unknown>;
  } catch (err) {
    return {
      uid: profile.uid,
      error: `Failed to read profile file: ${normalizeError(err)}`,
    };
  }
}
