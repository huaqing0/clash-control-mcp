/**
 * Tool: clash.optimize.github
 *
 * v1.0-C：GitHub 服务专项优化（只读）。
 *
 * 职责：
 *   - 检查 GitHub 相关域名的规则覆盖（github.com、api.github.com、codeload.github.com 等）
 *   - 分别检查网页、API 元数据和下载链路可达性
 *   - 逐层报告失败位置（DNS/TCP/TLS/HTTP/规则匹配）
 *
 * 边界：只读。不携带 GitHub Token、不执行 push/登录/仓库写操作、不读取私有仓库内容。
 * Per v2.3.1 §6 v1.0-C：GitHub 优化分别检查网页、API 元数据和下载链路。
 */

import type { MihomoClient } from '../mihomo-client.js';
import type { VergeDetectionResult } from '../verge-detector.js';
import { runServiceOptimizer, type ServiceOptimizerResult, type ServiceOptimizerParams } from './service-base.js';
import { GITHUB_MANIFEST } from './service-manifests.js';

export type { ServiceOptimizerResult, ServiceOptimizerParams };

/**
 * 执行 GitHub 服务专项诊断。
 * 全程只读，不修改任何配置。
 */
export async function optimizeGithub(
  client: MihomoClient,
  detection: VergeDetectionResult,
  params: ServiceOptimizerParams = {},
): Promise<ServiceOptimizerResult> {
  return runServiceOptimizer(
    client,
    detection,
    GITHUB_MANIFEST,
    'github',
    'GitHub 服务专项诊断：网页、API 元数据和下载链路可达性（不携带 Token，不执行 push/登录/写操作）',
    params,
  );
}
