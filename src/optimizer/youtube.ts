/**
 * Tool: clash.optimize.youtube
 *
 * v1.0-C：YouTube 服务专项优化（只读）。
 *
 * 职责：
 *   - 检查 YouTube 相关域名的规则覆盖（youtube.com、googlevideo.com、ytimg.com 等）
 *   - 检查 YouTube 主页和 API 端点网络可达性
 *   - 逐层报告失败位置（DNS/TCP/TLS/HTTP/规则匹配）
 *
 * 边界：只读。不承诺解锁区域限制、不修改账号状态、不读取观看历史、不携带登录凭据。
 * Per v2.3.1 §6 v1.0-C：YouTube 优化只检查网络可达性、线路表现和用户授权的区域信息。
 */

import type { MihomoClient } from '../mihomo-client.js';
import type { VergeDetectionResult } from '../verge-detector.js';
import { runServiceOptimizer, type ServiceOptimizerResult, type ServiceOptimizerParams } from './service-base.js';
import { YOUTUBE_MANIFEST } from './service-manifests.js';

export type { ServiceOptimizerResult, ServiceOptimizerParams };

/**
 * 执行 YouTube 服务专项诊断。
 * 全程只读，不修改任何配置。
 */
export async function optimizeYoutube(
  client: MihomoClient,
  detection: VergeDetectionResult,
  params: ServiceOptimizerParams = {},
): Promise<ServiceOptimizerResult> {
  return runServiceOptimizer(
    client,
    detection,
    YOUTUBE_MANIFEST,
    'youtube',
    'YouTube 服务专项诊断：网络可达性、线路表现（不承诺解锁，不修改账号状态，不携带登录凭据）',
    params,
  );
}
