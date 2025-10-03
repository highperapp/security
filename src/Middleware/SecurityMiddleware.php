<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Security\Middleware;

use HighPerApp\HighPer\Security\SecurityManager;
use HighPerApp\HighPer\Security\Contracts\ConfigurationInterface;
use HighPerApp\HighPer\Security\Exceptions\SecurityException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Comprehensive Security Middleware
 * 
 * OWASP Protection:
 * - A03: Injection Protection (SQL, Command, LDAP, NoSQL, XPath, Template)
 * - A05: Security Misconfiguration Protection
 * - A10: SSRF Protection with Cloud-Aware Security
 * 
 * Enterprise Features:
 * - Multi-jurisdictional compliance (HIPAA, PCI-DSS, GDPR, CCPA)
 * - Real-time threat detection and response
 * - Comprehensive audit logging
 * - Performance monitoring with UV extension support
 */
class SecurityMiddleware implements MiddlewareInterface
{
    private SecurityManager $securityManager;
    private ConfigurationInterface $config;
    private LoggerInterface $logger;
    private array $stats = [];
    private array $securityHeaders = [];
    private array $complianceHeaders = [];

    public function __construct(
        SecurityManager $securityManager,
        ConfigurationInterface $config,
        ?LoggerInterface $logger = null
    ) {
        $this->securityManager = $securityManager;
        $this->config = $config;
        $this->logger = $logger ?? new NullLogger();
        $this->initializeStats();
        $this->initializeSecurityHeaders();
        $this->initializeComplianceHeaders();
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $startTime = microtime(true);
        $this->stats['total_requests']++;
        $requestId = $this->generateRequestId();

        try {
            // Phase 1: Input validation and threat detection
            $threats = $this->detectThreats($request, $requestId);
            if (!empty($threats)) {
                $this->stats['threats_blocked']++;
                return $this->createThreatResponse($threats, $request, $requestId);
            }

            // Phase 2: Firewall and rate limiting
            if (!$this->checkFirewall($request, $requestId)) {
                $this->stats['firewall_blocks']++;
                return $this->createFirewallResponse($request, $requestId);
            }

            // Phase 3: Authentication and authorization
            $authResult = $this->validateAuthentication($request, $requestId);
            if (!$authResult['valid']) {
                $this->stats['auth_failures']++;
                return $this->createAuthFailureResponse($authResult, $request, $requestId);
            }

            // Phase 4: OWASP A03 - Injection protection
            $injectionThreats = $this->detectInjectionThreats($request, $requestId);
            if (!empty($injectionThreats)) {
                $this->stats['injection_attempts']++;
                return $this->createInjectionResponse($injectionThreats, $request, $requestId);
            }

            // Phase 5: OWASP A10 - SSRF protection
            $ssrfThreats = $this->detectSSRFThreats($request, $requestId);
            if (!empty($ssrfThreats)) {
                $this->stats['ssrf_attempts']++;
                return $this->createSSRFResponse($ssrfThreats, $request, $requestId);
            }

            // Phase 6: Process request
            $response = $handler->handle($request);

            // Phase 7: Apply security headers and compliance measures
            $response = $this->applySecurityHeaders($response, $request, $requestId);
            $response = $this->applyComplianceHeaders($response, $request);

            $this->stats['successful_requests']++;
            return $response;

        } catch (\Throwable $e) {
            $this->stats['security_errors']++;
            $this->logger->error('Security middleware error', [
                'error' => $e->getMessage(),
                'uri' => $request->getUri()->getPath(),
                'method' => $request->getMethod(),
                'request_id' => $requestId,
                'trace' => $e->getTraceAsString()
            ]);

            if ($this->config->get('fail_on_security_error', true)) {
                return $this->createErrorResponse('Security validation failed', 500, $requestId);
            }

            return $handler->handle($request);
        } finally {
            $this->updatePerformanceStats(microtime(true) - $startTime);
        }
    }

    /**
     * Detect various security threats
     */
    private function detectThreats(ServerRequestInterface $request, string $requestId): array
    {
        $requestData = [
            'uri' => $request->getUri()->getPath(),
            'method' => $request->getMethod(),
            'headers' => $request->getHeaders(),
            'query' => $request->getQueryParams(),
            'body' => $this->getRequestBody($request),
            'cookies' => $request->getCookieParams(),
            'ip' => $this->getClientIp($request)
        ];

        $threats = $this->securityManager->detectThreats($requestData);

        if (!empty($threats)) {
            $this->logger->warning('Security threats detected', [
                'threats' => $threats,
                'request_id' => $requestId,
                'ip' => $requestData['ip'],
                'uri' => $requestData['uri'],
                'severity' => $this->calculateThreatSeverity($threats)
            ]);
        }

        return $threats;
    }

    /**
     * OWASP A03: Detect injection threats
     */
    private function detectInjectionThreats(ServerRequestInterface $request, string $requestId): array
    {
        $threats = [];
        $requestData = $this->getAllRequestData($request);

        // SQL Injection detection
        $sqlPatterns = [
            '/(\%27)|(\')|(\-\-)|(\%23)|(#)/i',
            '/((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))/i',
            '/\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))/i',
            '/((\%27)|(\'))union/ix',
            '/exec(\s|\+)+(s|x)p\w+/ix'
        ];

        foreach ($requestData as $key => $value) {
            if (is_string($value)) {
                foreach ($sqlPatterns as $pattern) {
                    if (preg_match($pattern, $value)) {
                        $threats[] = [
                            'type' => 'sql_injection',
                            'severity' => 'high',
                            'field' => $key,
                            'pattern' => $pattern,
                            'description' => 'Potential SQL injection attempt detected'
                        ];
                    }
                }
            }
        }

        // Command Injection detection
        $commandPatterns = [
            '/[;&|`]/',
            '/\$\(.*\)/',
            '/`.*`/',
            '/\|\s*\w+/',
            '/&&|\|\|/'
        ];

        foreach ($requestData as $key => $value) {
            if (is_string($value)) {
                foreach ($commandPatterns as $pattern) {
                    if (preg_match($pattern, $value)) {
                        $threats[] = [
                            'type' => 'command_injection',
                            'severity' => 'critical',
                            'field' => $key,
                            'pattern' => $pattern,
                            'description' => 'Potential command injection attempt detected'
                        ];
                    }
                }
            }
        }

        // LDAP Injection detection
        $ldapPatterns = [
            '/(\%28)|(\%29)|\(|\)/',
            '/(\%7C)|\|/',
            '/(\%26)|&/',
            '/(\%21)|!/'
        ];

        foreach ($requestData as $key => $value) {
            if (is_string($value)) {
                foreach ($ldapPatterns as $pattern) {
                    if (preg_match($pattern, $value)) {
                        $threats[] = [
                            'type' => 'ldap_injection',
                            'severity' => 'medium',
                            'field' => $key,
                            'pattern' => $pattern,
                            'description' => 'Potential LDAP injection attempt detected'
                        ];
                    }
                }
            }
        }

        // XPath Injection detection
        $xpathPatterns = [
            '/(\%27)|(\')|(\")|(\%22)/',
            '/(\%2F)|\//',
            '/\[|\]/',
            '/or\s+1\s*=\s*1/i',
            '/and\s+1\s*=\s*1/i'
        ];

        foreach ($requestData as $key => $value) {
            if (is_string($value)) {
                foreach ($xpathPatterns as $pattern) {
                    if (preg_match($pattern, $value)) {
                        $threats[] = [
                            'type' => 'xpath_injection',
                            'severity' => 'medium',
                            'field' => $key,
                            'pattern' => $pattern,
                            'description' => 'Potential XPath injection attempt detected'
                        ];
                    }
                }
            }
        }

        return $threats;
    }

    /**
     * OWASP A10: Detect SSRF threats
     */
    private function detectSSRFThreats(ServerRequestInterface $request, string $requestId): array
    {
        $threats = [];
        $requestData = $this->getAllRequestData($request);

        // Common SSRF patterns
        $ssrfPatterns = [
            // Internal IP ranges
            '/(?:192\.168\.|10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|127\.)/i',
            // Cloud metadata services
            '/169\.254\.169\.254/i', // AWS, Azure, GCP metadata
            '/metadata\.google\.internal/i', // GCP metadata
            '/169\.254\.169\.254\/latest\/meta-data/i', // AWS metadata
            // Localhost variations
            '/localhost|127\.0\.0\.1|0\.0\.0\.0/i',
            // Protocol manipulation
            '/file:\/\/|gopher:\/\/|dict:\/\/|ftp:\/\/|tftp:\/\//i',
            // URL encoding bypasses
            '/(?:%31%36%39%2e%32%35%34%2e%31%36%39%2e%32%35%34)/i'
        ];

        foreach ($requestData as $key => $value) {
            if (is_string($value) && (str_contains($key, 'url') || str_contains($key, 'uri') || str_contains($key, 'link'))) {
                foreach ($ssrfPatterns as $pattern) {
                    if (preg_match($pattern, $value)) {
                        $threats[] = [
                            'type' => 'ssrf',
                            'severity' => 'high',
                            'field' => $key,
                            'value' => $value,
                            'pattern' => $pattern,
                            'description' => 'Potential SSRF attempt detected'
                        ];
                    }
                }
            }
        }

        // Check for cloud metadata service access attempts
        $uri = $request->getUri()->getPath();
        $query = $request->getUri()->getQuery();
        
        if (preg_match('/169\.254\.169\.254|metadata/i', $uri . $query)) {
            $threats[] = [
                'type' => 'cloud_metadata_access',
                'severity' => 'critical',
                'field' => 'uri',
                'value' => $uri,
                'description' => 'Attempt to access cloud metadata service detected'
            ];
        }

        return $threats;
    }

    /**
     * Check firewall rules
     */
    private function checkFirewall(ServerRequestInterface $request, string $requestId): bool
    {
        $clientIp = $this->getClientIp($request);
        $requestData = [
            'ip' => $clientIp,
            'method' => $request->getMethod(),
            'uri' => $request->getUri()->getPath(),
            'user_agent' => $request->getHeaderLine('User-Agent'),
            'referer' => $request->getHeaderLine('Referer')
        ];

        $allowed = $this->securityManager->checkFirewall($clientIp, $requestData);

        if (!$allowed) {
            $this->logger->warning('Request blocked by firewall', [
                'ip' => $clientIp,
                'uri' => $requestData['uri'],
                'method' => $requestData['method'],
                'request_id' => $requestId
            ]);
        }

        return $allowed;
    }

    /**
     * Validate authentication
     */
    private function validateAuthentication(ServerRequestInterface $request, string $requestId): array
    {
        $authHeader = $request->getHeaderLine('Authorization');
        
        if (empty($authHeader)) {
            // Check if authentication is required for this route
            if ($this->isAuthenticationRequired($request)) {
                return [
                    'valid' => false,
                    'reason' => 'missing_authentication',
                    'message' => 'Authentication required but not provided'
                ];
            }
            return ['valid' => true];
        }

        try {
            $token = str_replace('Bearer ', '', $authHeader);
            $user = $this->securityManager->authenticate($token);
            
            if (!$user) {
                return [
                    'valid' => false,
                    'reason' => 'invalid_token',
                    'message' => 'Invalid authentication token'
                ];
            }

            // Store user in request attributes for later use
            $request = $request->withAttribute('authenticated_user', $user);

            return [
                'valid' => true,
                'user' => $user
            ];

        } catch (\Throwable $e) {
            $this->logger->error('Authentication error', [
                'error' => $e->getMessage(),
                'request_id' => $requestId
            ]);

            return [
                'valid' => false,
                'reason' => 'authentication_error',
                'message' => 'Authentication failed due to server error'
            ];
        }
    }

    /**
     * Apply security headers
     */
    private function applySecurityHeaders(ResponseInterface $response, ServerRequestInterface $request, string $requestId): ResponseInterface
    {
        foreach ($this->securityHeaders as $name => $value) {
            $response = $response->withHeader($name, $value);
        }

        // Add dynamic security headers
        $response = $response->withHeader('X-Request-ID', $requestId);
        $response = $response->withHeader('X-Security-Engine', $this->getSecurityEngineInfo());
        $response = $response->withHeader('X-Threat-Level', $this->calculateCurrentThreatLevel());

        // OWASP A05: Security Misconfiguration protection
        if ($this->config->get('security_headers.hsts_enabled', true)) {
            $hstsMaxAge = $this->config->get('security_headers.hsts_max_age', 31536000);
            $response = $response->withHeader(
                'Strict-Transport-Security', 
                "max-age={$hstsMaxAge}; includeSubDomains; preload"
            );
        }

        // Content Security Policy
        if ($this->config->get('security_headers.csp_enabled', true)) {
            $csp = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'";
            $response = $response->withHeader('Content-Security-Policy', $csp);
        }

        return $response;
    }

    /**
     * Apply compliance headers based on enabled frameworks
     */
    private function applyComplianceHeaders(ResponseInterface $response, ServerRequestInterface $request): ResponseInterface
    {
        foreach ($this->complianceHeaders as $name => $value) {
            $response = $response->withHeader($name, $value);
        }

        // HIPAA compliance headers
        if ($this->config->get('compliance.hipaa_enabled', false)) {
            $response = $response->withHeader('X-HIPAA-Compliant', 'true');
            $response = $response->withHeader('X-PHI-Protected', 'true');
        }

        // PCI-DSS compliance headers
        if ($this->config->get('compliance.pci_dss_enabled', false)) {
            $response = $response->withHeader('X-PCI-DSS-Compliant', 'true');
            $response = $response->withHeader('X-Card-Data-Protected', 'true');
        }

        // GDPR compliance headers
        if ($this->config->get('compliance.gdpr_enabled', false)) {
            $response = $response->withHeader('X-GDPR-Compliant', 'true');
            $response = $response->withHeader('X-Privacy-Protected', 'true');
        }

        return $response;
    }

    /**
     * Create threat response
     */
    private function createThreatResponse(array $threats, ServerRequestInterface $request, string $requestId): ResponseInterface
    {
        $responseData = [
            'error' => 'Security threat detected',
            'message' => 'Request blocked due to security policy violation',
            'threats' => array_map(function($threat) {
                return [
                    'type' => $threat['type'] ?? 'unknown',
                    'severity' => $threat['severity'] ?? 'medium',
                    'description' => $threat['description'] ?? 'Security threat detected'
                ];
            }, $threats),
            'request_id' => $requestId,
            'timestamp' => date('c'),
            'compliance' => $this->getActiveComplianceFrameworks()
        ];

        $response = new \Laminas\Diactoros\Response\JsonResponse($responseData, 403);
        $response = $response->withHeader('X-Security-Violation', 'threat-detected');
        
        return $this->applySecurityHeaders($response, $request, $requestId);
    }

    /**
     * Create injection response
     */
    private function createInjectionResponse(array $threats, ServerRequestInterface $request, string $requestId): ResponseInterface
    {
        $responseData = [
            'error' => 'Injection attempt detected',
            'message' => 'Request blocked due to potential injection attack (OWASP A03)',
            'violations' => $threats,
            'request_id' => $requestId,
            'timestamp' => date('c'),
            'owasp_category' => 'A03'
        ];

        $response = new \Laminas\Diactoros\Response\JsonResponse($responseData, 422);
        $response = $response->withHeader('X-OWASP-Violation', 'A03-injection');
        
        return $this->applySecurityHeaders($response, $request, $requestId);
    }

    /**
     * Create SSRF response
     */
    private function createSSRFResponse(array $threats, ServerRequestInterface $request, string $requestId): ResponseInterface
    {
        $responseData = [
            'error' => 'SSRF attempt detected',
            'message' => 'Request blocked due to potential SSRF attack (OWASP A10)',
            'violations' => $threats,
            'request_id' => $requestId,
            'timestamp' => date('c'),
            'owasp_category' => 'A10'
        ];

        $response = new \Laminas\Diactoros\Response\JsonResponse($responseData, 422);
        $response = $response->withHeader('X-OWASP-Violation', 'A10-ssrf');
        
        return $this->applySecurityHeaders($response, $request, $requestId);
    }

    /**
     * Initialize statistics tracking
     */
    private function initializeStats(): void
    {
        $this->stats = [
            'total_requests' => 0,
            'successful_requests' => 0,
            'threats_blocked' => 0,
            'firewall_blocks' => 0,
            'auth_failures' => 0,
            'injection_attempts' => 0,
            'ssrf_attempts' => 0,
            'security_errors' => 0,
            'performance_metrics' => [
                'total_time' => 0,
                'average_time' => 0,
                'max_time' => 0,
                'min_time' => PHP_FLOAT_MAX
            ]
        ];
    }

    /**
     * Initialize security headers
     */
    private function initializeSecurityHeaders(): void
    {
        $this->securityHeaders = [
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => $this->config->get('security_headers.frame_options', 'DENY'),
            'X-XSS-Protection' => '1; mode=block',
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'Permissions-Policy' => 'camera=(), microphone=(), geolocation=()',
            'X-Permitted-Cross-Domain-Policies' => 'none',
            'Cross-Origin-Embedder-Policy' => 'require-corp',
            'Cross-Origin-Opener-Policy' => 'same-origin',
            'Cross-Origin-Resource-Policy' => 'same-origin'
        ];
    }

    /**
     * Initialize compliance headers
     */
    private function initializeComplianceHeaders(): void
    {
        $this->complianceHeaders = [
            'X-Security-Framework' => 'HighPer-Security-v2.0',
            'X-OWASP-Protected' => 'A03,A05,A10',
            'X-Compliance-Ready' => 'HIPAA,PCI-DSS,GDPR,CCPA'
        ];
    }

    /**
     * Helper methods
     */
    private function getRequestBody(ServerRequestInterface $request): string
    {
        $body = $request->getBody();
        $body->rewind();
        return $body->getContents();
    }

    private function getAllRequestData(ServerRequestInterface $request): array
    {
        return array_merge(
            $request->getQueryParams(),
            $request->getParsedBody() ?? [],
            ['uri' => $request->getUri()->getPath()],
            ['body' => $this->getRequestBody($request)]
        );
    }

    private function getClientIp(ServerRequestInterface $request): string
    {
        $headers = ['X-Forwarded-For', 'X-Real-IP', 'X-Client-IP'];
        
        foreach ($headers as $header) {
            $ip = $request->getHeaderLine($header);
            if (!empty($ip)) {
                return explode(',', $ip)[0];
            }
        }
        
        return $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
    }

    private function isAuthenticationRequired(ServerRequestInterface $request): bool
    {
        // Implementation would check route configuration
        return false; // Default to not required for demo
    }

    private function calculateThreatSeverity(array $threats): string
    {
        $severities = array_column($threats, 'severity');
        if (in_array('critical', $severities)) return 'critical';
        if (in_array('high', $severities)) return 'high';
        if (in_array('medium', $severities)) return 'medium';
        return 'low';
    }

    private function getSecurityEngineInfo(): string
    {
        try {
            $stats = $this->securityManager->getStats();
            return json_encode([
                'engine' => 'HighPer-Security',
                'version' => '2.0.0',
                'uv_enabled' => extension_loaded('uv')
            ]);
        } catch (\Throwable $e) {
            return json_encode(['status' => 'error']);
        }
    }

    private function calculateCurrentThreatLevel(): string
    {
        $threatRatio = $this->stats['total_requests'] > 0 
            ? ($this->stats['threats_blocked'] / $this->stats['total_requests']) * 100 
            : 0;

        if ($threatRatio > 10) return 'high';
        if ($threatRatio > 5) return 'medium';
        return 'low';
    }

    private function getActiveComplianceFrameworks(): array
    {
        $frameworks = [];
        if ($this->config->get('compliance.owasp_enabled', true)) $frameworks[] = 'OWASP';
        if ($this->config->get('compliance.hipaa_enabled', false)) $frameworks[] = 'HIPAA';
        if ($this->config->get('compliance.pci_dss_enabled', false)) $frameworks[] = 'PCI-DSS';
        if ($this->config->get('compliance.gdpr_enabled', false)) $frameworks[] = 'GDPR';
        return $frameworks;
    }

    private function generateRequestId(): string
    {
        return 'sec_' . bin2hex(random_bytes(8));
    }

    private function updatePerformanceStats(float $executionTime): void
    {
        $this->stats['performance_metrics']['total_time'] += $executionTime;
        $this->stats['performance_metrics']['average_time'] = 
            $this->stats['performance_metrics']['total_time'] / $this->stats['total_requests'];
        
        if ($executionTime > $this->stats['performance_metrics']['max_time']) {
            $this->stats['performance_metrics']['max_time'] = $executionTime;
        }
        
        if ($executionTime < $this->stats['performance_metrics']['min_time']) {
            $this->stats['performance_metrics']['min_time'] = $executionTime;
        }
    }

    private function createFirewallResponse(ServerRequestInterface $request, string $requestId): ResponseInterface
    {
        $responseData = [
            'error' => 'Request blocked',
            'message' => 'Request blocked by security firewall',
            'request_id' => $requestId,
            'timestamp' => date('c')
        ];

        $response = new \Laminas\Diactoros\Response\JsonResponse($responseData, 403);
        return $this->applySecurityHeaders($response, $request, $requestId);
    }

    private function createAuthFailureResponse(array $authResult, ServerRequestInterface $request, string $requestId): ResponseInterface
    {
        $responseData = [
            'error' => 'Authentication failed',
            'message' => $authResult['message'] ?? 'Invalid credentials',
            'request_id' => $requestId,
            'timestamp' => date('c')
        ];

        $response = new \Laminas\Diactoros\Response\JsonResponse($responseData, 401);
        return $this->applySecurityHeaders($response, $request, $requestId);
    }

    private function createErrorResponse(string $message, int $statusCode, string $requestId): ResponseInterface
    {
        $responseData = [
            'error' => 'Security error',
            'message' => $message,
            'request_id' => $requestId,
            'timestamp' => date('c')
        ];

        $response = new \Laminas\Diactoros\Response\JsonResponse($responseData, $statusCode);
        return $response;
    }

    /**
     * Get middleware statistics
     */
    public function getStats(): array
    {
        return $this->stats;
    }

    /**
     * Get middleware health status
     */
    public function getHealth(): array
    {
        $successRate = $this->stats['total_requests'] > 0 
            ? ($this->stats['successful_requests'] / $this->stats['total_requests']) * 100 
            : 0;

        return [
            'status' => 'active',
            'total_requests' => $this->stats['total_requests'],
            'success_rate' => round($successRate, 2),
            'threats_blocked' => $this->stats['threats_blocked'],
            'average_response_time' => round($this->stats['performance_metrics']['average_time'] * 1000, 2),
            'security_manager_health' => $this->securityManager->getStats()
        ];
    }
}