/**
 * v1.0-C 服务探针清单 — 版本化的服务探测目标定义。
 *
 * Per v2.3.1 §6 v1.0-C：
 *   每个服务使用版本化的 Service Probe Manifest，明确目标类别、允许的方法、
 *   成功条件、超时、隐私影响和响应大小上限；不得把大量域名硬编码在业务逻辑中。
 *
 * 安全边界：
 *   - 不读取账号 Cookie、Token、浏览记录或私人内容
 *   - 不调用产生费用的模型接口（如 OpenAI completions）
 *   - 不执行 push、登录或任意仓库写操作
 *   - 不承诺解锁、规避服务限制或修改账号状态
 *   - 登录失败、区域限制、HTTP 401/403、DRM 状态不判定为 Clash 网络故障
 */

export interface ServiceProbeTarget {
  /** 探针目标 URL */
  url: string;
  /** 目标标签 */
  label: string;
  /** 探针类别 */
  category: 'http' | 'dns' | 'tcp' | 'tls';
  /** 允许的 HTTP 方法 */
  method: 'GET' | 'HEAD';
  /** 成功条件：HTTP 状态码范围或特定行为 */
  successCondition: {
    /** 期望的状态码范围 */
    statusCodes?: number[];
    /** 允许的重定向目标（如登录页） */
    allowRedirectTo?: string[];
    /** 描述 */
    description: string;
  };
  /** 超时（ms） */
  timeoutMs: number;
  /** 最大响应字节数 */
  maxResponseBytes: number;
  /** 隐私影响描述 */
  privacyImpact: string;
  /** 此探针测试的层级 */
  layer: 'dns' | 'tcp' | 'tls' | 'http' | 'rule_match' | 'proxy_group' | 'node_quality';
}

export interface ServiceManifest {
  /** 服务名称 */
  serviceName: 'openai' | 'github' | 'youtube' | 'streaming';
  /** 清单版本 */
  manifestVersion: string;
  /** 服务描述 */
  description: string;
  /** 探针目标 */
  targets: ServiceProbeTarget[];
  /** 相关域名（用于规则匹配检查） */
  relatedDomains: string[];
  /** 隐私边界声明 */
  privacyBoundary: string;
  /** 不做的事 */
  prohibitedActions: string[];
}

// =====================
// OpenAI Service Manifest
// =====================

export const OPENAI_MANIFEST: ServiceManifest = {
  serviceName: 'openai',
  manifestVersion: '1.0.0',
  description: 'OpenAI 服务网络可达性诊断',
  targets: [
    {
      url: 'https://api.openai.com/v1/models',
      label: 'openai_api',
      category: 'http',
      method: 'GET',
      successCondition: {
        // 401 表示网络可达但未认证 — 这是预期的，因为我们不携带 API Key
        // 200 表示完全可达
        statusCodes: [200, 401],
        description: 'HTTP 200（已认证）或 401（未认证但网络可达）。401 不判定为网络故障。',
      },
      timeoutMs: 10_000,
      maxResponseBytes: 1024,
      privacyImpact: '不携带 API Key，不调用产生费用的 completions/chat 接口。仅检查 /v1/models 端点可达性。',
      layer: 'http',
    },
    {
      url: 'https://chat.openai.com',
      label: 'openai_chat',
      category: 'http',
      method: 'GET',
      successCondition: {
        // 200 或重定向到登录页都算网络可达
        statusCodes: [200, 301, 302, 303, 307, 308],
        allowRedirectTo: ['auth0.openai.com', 'login.openai.com', 'chatgpt.com'],
        description: 'HTTP 200 或重定向到登录页表示网络可达。',
      },
      timeoutMs: 10_000,
      maxResponseBytes: 1024,
      privacyImpact: '不读取页面内容，不提交表单，不携带 Cookie。仅检查 HTTP 响应状态。',
      layer: 'http',
    },
  ],
  relatedDomains: [
    'openai.com',
    'api.openai.com',
    'chat.openai.com',
    'chatgpt.com',
    'auth0.openai.com',
    'cdn.openai.com',
    'oaistatic.com',
    'oaiusercontent.com',
  ],
  privacyBoundary: '不收集 API Key、不调用产生费用的模型接口、不读取聊天记录、不携带认证凭据',
  prohibitedActions: [
    '不调用 /v1/chat/completions 等计费接口',
    '不携带 API Key 或 Bearer Token',
    '不读取聊天历史或会话内容',
    '不模拟登录流程',
  ],
};

// =====================
// GitHub Service Manifest
// =====================

export const GITHUB_MANIFEST: ServiceManifest = {
  serviceName: 'github',
  manifestVersion: '1.0.0',
  description: 'GitHub 服务网络可达性诊断',
  targets: [
    {
      url: 'https://github.com',
      label: 'github_web',
      category: 'http',
      method: 'GET',
      successCondition: {
        statusCodes: [200],
        description: 'HTTP 200 表示 GitHub 主页可达。',
      },
      timeoutMs: 10_000,
      maxResponseBytes: 1024,
      privacyImpact: '不携带 GitHub Token，不读取仓库内容，不执行任何写操作。',
      layer: 'http',
    },
    {
      url: 'https://api.github.com',
      label: 'github_api',
      category: 'http',
      method: 'GET',
      successCondition: {
        // 200 表示 API 可达
        statusCodes: [200],
        description: 'HTTP 200 表示 GitHub API 元数据端点可达。',
      },
      timeoutMs: 10_000,
      maxResponseBytes: 1024,
      privacyImpact: '仅访问 API 根端点（返回 API 元信息），不访问任何仓库数据。',
      layer: 'http',
    },
    {
      url: 'https://codeload.github.com',
      label: 'github_codeload',
      category: 'http',
      method: 'HEAD',
      successCondition: {
        // 根路径在 GitHub 真实服务中会重定向到 github.com。
        statusCodes: [200, 301, 302, 307, 308, 404],
        allowRedirectTo: ['github.com'],
        description: 'HTTP 200/404 或安全重定向到 github.com 表示下载服务可达。',
      },
      timeoutMs: 10_000,
      maxResponseBytes: 0,
      privacyImpact: '仅检查 codeload（下载服务）可达性，不下载任何文件。',
      layer: 'http',
    },
  ],
  relatedDomains: [
    'github.com',
    'api.github.com',
    'codeload.github.com',
    'raw.githubusercontent.com',
    'objects.githubusercontent.com',
    'github.io',
    'githubusercontent.com',
    'ghcr.io',
  ],
  privacyBoundary: '不携带 GitHub Token、不执行 push/登录/仓库写操作、不读取私有仓库内容',
  prohibitedActions: [
    '不执行 git push 或任何仓库写操作',
    '不模拟登录流程',
    '不携带 GitHub Token 或 Session Cookie',
    '不下载仓库内容',
  ],
};

// =====================
// YouTube Service Manifest
// =====================

export const YOUTUBE_MANIFEST: ServiceManifest = {
  serviceName: 'youtube',
  manifestVersion: '1.0.0',
  description: 'YouTube 服务网络可达性诊断',
  targets: [
    {
      url: 'https://www.youtube.com',
      label: 'youtube_web',
      category: 'http',
      method: 'GET',
      successCondition: {
        statusCodes: [200],
        description: 'HTTP 200 表示 YouTube 主页可达。',
      },
      timeoutMs: 10_000,
      maxResponseBytes: 1024,
      privacyImpact: '不携带登录凭据，不读取观看历史，不播放视频。',
      layer: 'http',
    },
    {
      url: 'https://www.googleapis.com/discovery/v1/apis/youtube/v3/rest',
      label: 'youtube_api',
      category: 'http',
      method: 'GET',
      successCondition: {
        statusCodes: [200],
        description: 'HTTP 200 表示公开的 YouTube API discovery 元数据端点可达。',
      },
      timeoutMs: 10_000,
      maxResponseBytes: 1024,
      privacyImpact: '不携带 API Key，仅读取公开 API discovery 元数据，不读取视频或账号数据。',
      layer: 'http',
    },
  ],
  relatedDomains: [
    'youtube.com',
    'www.youtube.com',
    'm.youtube.com',
    'youtu.be',
    'googleapis.com',
    'googlevideo.com',
    'ytimg.com',
    'ggpht.com',
    'youtubei.googleapis.com',
  ],
  privacyBoundary: '不承诺解锁区域限制、不修改账号状态、不读取观看历史、不携带登录凭据',
  prohibitedActions: [
    '不承诺解锁区域限制',
    '不修改账号设置或区域偏好',
    '不读取观看历史或推荐内容',
    '不携带登录 Cookie 或 OAuth Token',
    '不将区域限制判定为网络故障',
  ],
};

// =====================
// Streaming Service Manifest
// =====================

export const STREAMING_MANIFEST: ServiceManifest = {
  serviceName: 'streaming',
  manifestVersion: '1.0.0',
  description: '通用流媒体服务网络可达性诊断',
  targets: [
    {
      url: 'https://www.netflix.com',
      label: 'netflix_web',
      category: 'http',
      method: 'GET',
      successCondition: {
        statusCodes: [200],
        description: 'HTTP 200 表示 Netflix 主页可达。',
      },
      timeoutMs: 10_000,
      maxResponseBytes: 1024,
      privacyImpact: '不携带登录凭据，不读取观看历史。',
      layer: 'http',
    },
    {
      url: 'https://www.disneyplus.com',
      label: 'disney_web',
      category: 'http',
      method: 'GET',
      successCondition: {
        statusCodes: [200],
        description: 'HTTP 200 表示 Disney+ 主页可达。',
      },
      timeoutMs: 10_000,
      maxResponseBytes: 1024,
      privacyImpact: '不携带登录凭据，不读取观看历史。',
      layer: 'http',
    },
    {
      url: 'https://www.primevideo.com',
      label: 'prime_video_web',
      category: 'http',
      method: 'GET',
      successCondition: {
        statusCodes: [200, 301, 302, 307, 308],
        allowRedirectTo: ['primevideo.com'],
        description: 'HTTP 200 或 Prime Video 自有域名内的安全重定向表示主页可达。',
      },
      timeoutMs: 10_000,
      maxResponseBytes: 1024,
      privacyImpact: '不携带登录凭据，不读取观看历史。',
      layer: 'http',
    },
  ],
  relatedDomains: [
    'netflix.com',
    'www.netflix.com',
    'nflxvideo.net',
    'disneyplus.com',
    'www.disneyplus.com',
    'primevideo.com',
    'www.primevideo.com',
    'amazonvideo.com',
    'hbomax.com',
    'streaming.max.com',
  ],
  privacyBoundary: '不承诺解锁、不规避服务限制、不修改账号状态、不读取观看历史',
  prohibitedActions: [
    '不承诺解锁 DRM 或区域限制',
    '不修改账号设置',
    '不读取观看历史或个人内容',
    '不携带登录凭据',
    '不将 DRM 状态或区域限制判定为网络故障',
  ],
};

export const ALL_SERVICE_MANIFESTS: Record<string, ServiceManifest> = {
  openai: OPENAI_MANIFEST,
  github: GITHUB_MANIFEST,
  youtube: YOUTUBE_MANIFEST,
  streaming: STREAMING_MANIFEST,
};
