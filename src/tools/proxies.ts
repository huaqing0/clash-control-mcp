/**
 * Tools: clash.runtime.list_proxy_groups, clash.runtime.get_proxy_group
 * List policy groups (summarized) or get a specific group with candidates (paginated).
 */

import type { MihomoClient } from '../mihomo-client.js';
import { summarizeProxyGroups, getProxyGroupDetail, paginateItems } from '../payload.js';
import type { PaginationParams } from '../mihomo/types.js';
import { ClashControlMcpError, ErrorCode } from '../errors.js';

export async function listProxyGroups(client: MihomoClient, params: PaginationParams = {}) {
  const proxies = await client.getProxies();
  const groups = summarizeProxyGroups(proxies);
  return paginateItems(groups, params, (group, filter) =>
    [group.name, group.type, group.current].some((value) => value.toLowerCase().includes(filter))
  );
}

export async function getProxyGroup(
  client: MihomoClient,
  groupName: string,
  params: PaginationParams = {}
) {
  const proxies = await client.getProxies();
  const result = getProxyGroupDetail(proxies, groupName, params);
  if ('type' in result && result.type === 'unknown') {
    throw new ClashControlMcpError(ErrorCode.GROUP_NOT_FOUND, `Proxy group "${groupName}" not found`, false);
  }
  return result;
}
