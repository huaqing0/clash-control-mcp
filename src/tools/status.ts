/**
 * Tool: clash.runtime.get_status
 * Returns Mihomo runtime status: version, mode, ports, connections count, traffic.
 */

import type { MihomoClient } from '../mihomo-client.js';
import { redactValue } from '../redaction.js';

export interface StatusResult {
  connected: boolean;
  controller: string;
  version: string;
  mode: string;
  mixedPort: number;
  allowLan: boolean;
  ipv6: boolean;
  unifiedDelay: boolean;
  tunEnabled: boolean;
  connections: number;
  uploadBytes: number;
  downloadBytes: number;
}

export async function getStatus(client: MihomoClient): Promise<StatusResult> {
  const [version, configs, connections] = await Promise.all([
    client.getVersion(),
    client.getConfigs(),
    client.getConnections(),
  ]);

  const result: StatusResult = {
    connected: true,
    controller: '(connected)',
    version: version.version,
    mode: (configs as Record<string, unknown>).mode as string,
    mixedPort: (configs as Record<string, unknown>)['mixed-port'] as number,
    allowLan: (configs as Record<string, unknown>)['allow-lan'] as boolean,
    ipv6: (configs as Record<string, unknown>).ipv6 as boolean,
    unifiedDelay: (configs as Record<string, unknown>)['unified-delay'] as boolean,
    tunEnabled:
      typeof (configs as Record<string, unknown>).tun === 'object' &&
      ((configs as Record<string, unknown>).tun as Record<string, unknown>)?.enable === true,
    connections: connections.connections.length,
    uploadBytes: connections.uploadTotal,
    downloadBytes: connections.downloadTotal,
  };

  return redactValue(result) as StatusResult;
}
