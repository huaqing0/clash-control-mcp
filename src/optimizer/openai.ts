/**
 * Tool: clash.optimize.openai
 *
 * v1.0-C：OpenAI 服务专项优化（只读）。
 *
 * 职责：
 *   - 检查 OpenAI 相关域名的规则覆盖（api.openai.com、chat.openai.com、chatgpt.com 等）
 *   - 检查 API 端点网络可达性（不携带 API Key，不调用计费接口）
 *   - 检查 Chat 端点网络可达性（不携带 Cookie，不读取内容）
 *   - 逐层报告失败位置（DNS/TCP/TLS/HTTP/规则匹配）
 *
 * 边界：只读。不收集 API Key、不调用产生费用的模型接口、不读取聊天记录、不携带认证凭据。
 * Per v2.3.1 §6 v1.0-C：OpenAI 优化重点检查规则覆盖、出口稳定性和长连接条件。
 */

import type { MihomoClient } from '../mihomo-client.js';
import type { VergeDetectionResult } from '../verge-detector.js';
import { runServiceOptimizer, type ServiceOptimizerResult, type ServiceOptimizerParams } from './service-base.js';
import { OPENAI_MANIFEST } from './service-manifests.js';

export type { ServiceOptimizerResult, ServiceOptimizerParams };

/**
 * 执行 OpenAI 服务专项诊断。
 * 全程只读，不修改任何配置。
 */
export async function optimizeOpenai(
  client: MihomoClient,
  detection: VergeDetectionResult,
  params: ServiceOptimizerParams = {},
): Promise<ServiceOptimizerResult> {
  return runServiceOptimizer(
    client,
    detection,
    OPENAI_MANIFEST,
    'openai',
    'OpenAI 服务专项诊断：规则覆盖、API/Chat 端点可达性、出口稳定性（不收集 API Key，不调用计费接口）',
    params,
  );
}
