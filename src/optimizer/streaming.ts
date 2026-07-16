/**
 * Tool: clash.optimize.streaming
 *
 * v1.0-C：通用流媒体服务专项优化（只读）。
 *
 * 职责：
 *   - 检查流媒体相关域名的规则覆盖（netflix.com、disneyplus.com、primevideo.com 等）
 *   - 检查 Netflix、Disney+、Prime Video 主页网络可达性
 *   - 逐层报告失败位置（DNS/TCP/TLS/HTTP/规则匹配）
 *
 * 边界：只读。不承诺解锁、不规避服务限制、不修改账号状态、不读取观看历史。
 * Per v2.3.1 §6 v1.0-C：Streaming 优化只检查网络可达性；不得将 DRM 状态或区域限制判定为网络故障。
 */

import type { MihomoClient } from '../mihomo-client.js';
import type { VergeDetectionResult } from '../verge-detector.js';
import { runServiceOptimizer, type ServiceOptimizerResult, type ServiceOptimizerParams } from './service-base.js';
import { STREAMING_MANIFEST } from './service-manifests.js';

export type { ServiceOptimizerResult, ServiceOptimizerParams };

/**
 * 执行通用流媒体服务专项诊断。
 * 全程只读，不修改任何配置。
 */
export async function optimizeStreaming(
  client: MihomoClient,
  detection: VergeDetectionResult,
  params: ServiceOptimizerParams = {},
): Promise<ServiceOptimizerResult> {
  return runServiceOptimizer(
    client,
    detection,
    STREAMING_MANIFEST,
    'streaming',
    '流媒体服务专项诊断：Netflix/Disney+/Prime Video 网络可达性（不承诺解锁，不修改账号状态，不将 DRM/区域限制判定为网络故障）',
    params,
  );
}
