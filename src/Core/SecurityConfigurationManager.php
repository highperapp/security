<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Security\Core;

use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Security Configuration Manager - OWASP A05: Security Misconfiguration Protection
 * 
 * Features:
 * - Secure default configurations
 * - Security header enforcement
 * - Error handling hardening
 * - Admin interface protection
 * - Unnecessary feature disabling
 * - Environment-specific security settings
 * - Configuration validation and monitoring
 */
class SecurityConfigurationManager
{
    private LoggerInterface $logger;
    private array $config;
    private array $stats = [];
    private array $securityHeaders = [];

    public function __construct(array $config = [], ?LoggerInterface $logger = null)
    {
        $this->logger = $logger ?? new NullLogger();
        $this->config = array_merge([
            // Core Security Configuration
            'secure_defaults' => true,
            'disable_unnecessary_features' => true,
            'secure_headers' => true,
            'error_handling_secure' => true,
            'admin_interface_protection' => true,
            'debug_mode' => false,
            'expose_php_version' => false,
            'expose_server_version' => false,
            'content_security_policy' => true,
            'permissions_policy' => true,
            'cross_origin_embedder_policy' => true,
            'cross_origin_opener_policy' => true,
            'cross_origin_resource_policy' => true,
            'referrer_policy' => 'strict-origin-when-cross-origin',
            'environment' => 'production',
            'admin_paths' => ['/admin', '/dashboard', '/manage', '/control'],
            
            // Phase 4 Enterprise Security Features
            'enterprise_security_enabled' => true,
            'owasp_protection_enabled' => true,
            'pci_dss_compliance' => false,
            'hipaa_compliance' => false,
            'gdpr_compliance' => true,
            'multi_jurisdictional_privacy' => true,
            'fips_140_2_mode' => false,
            'vault_integration' => false,
            
            // Security Middleware Configuration
            'rate_limiting_enabled' => true,
            'rate_limit_requests_per_hour' => 1000,
            'security_headers_middleware' => true,
            'enterprise_security_middleware' => true,
            
            // Tokenization and Encryption
            'payment_tokenization_enabled' => false,
            'phi_encryption_enabled' => false,
            'field_level_encryption' => true,
            
            // Privacy Controls
            'unified_privacy_framework' => true,
            'auto_jurisdiction_detection' => true,
            'data_subject_rights_enabled' => true,
            'sensitive_files' => ['.env', '.htaccess', 'composer.json', 'config.php']
        ], $config);

        $this->initializeStats();
        $this->initializeSecurityHeaders();
        $this->applySecureDefaults();
    }

    /**
     * Initialize statistics tracking
     */
    private function initializeStats(): void
    {
        $this->stats = [
            'configuration_checks' => 0,
            'security_headers_applied' => 0,
            'admin_access_attempts' => 0,
            'sensitive_file_access_attempts' => 0,
            'configuration_violations' => 0,
            'error_exposures_prevented' => 0
        ];
    }

    /**
     * Initialize security headers
     */
    private function initializeSecurityHeaders(): void
    {
        $this->securityHeaders = [
            // Basic security headers
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'DENY',
            'X-XSS-Protection' => '1; mode=block',
            'Referrer-Policy' => $this->config['referrer_policy'],
            
            // HTTPS enforcement
            'Strict-Transport-Security' => 'max-age=31536000; includeSubDomains; preload',
            
            // Content Security Policy
            'Content-Security-Policy' => $this->buildContentSecurityPolicy(),
            
            // Permissions Policy (Feature Policy)
            'Permissions-Policy' => $this->buildPermissionsPolicy(),
            
            // Cross-Origin policies
            'Cross-Origin-Embedder-Policy' => 'require-corp',
            'Cross-Origin-Opener-Policy' => 'same-origin',
            'Cross-Origin-Resource-Policy' => 'same-origin',
            
            // Remove server information
            'Server' => $this->config['expose_server_version'] ? null : 'HighPer Framework'
        ];

        // Remove PHP version exposure
        if (!$this->config['expose_php_version']) {
            ini_set('expose_php', '0');
        }
    }

    /**
     * Build Content Security Policy
     */
    private function buildContentSecurityPolicy(): string
    {
        if (!$this->config['content_security_policy']) {
            return '';
        }

        $policies = [
            "default-src 'self'",
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'", // Adjust based on needs
            "style-src 'self' 'unsafe-inline'",
            "img-src 'self' data: https:",
            "font-src 'self' data:",
            "connect-src 'self'",
            "media-src 'self'",
            "object-src 'none'",
            "child-src 'none'",
            "frame-ancestors 'none'",
            "form-action 'self'",
            "base-uri 'self'",
            "manifest-src 'self'"
        ];

        return implode('; ', $policies);
    }

    /**
     * Build Permissions Policy
     */
    private function buildPermissionsPolicy(): string
    {
        if (!$this->config['permissions_policy']) {
            return '';
        }

        $policies = [
            'camera=()',
            'microphone=()',
            'geolocation=()',
            'interest-cohort=()',
            'payment=()',
            'usb=()',
            'magnetometer=()',
            'accelerometer=()',
            'gyroscope=()',
            'fullscreen=(self)',
            'picture-in-picture=()'
        ];

        return implode(', ', $policies);
    }

    /**
     * Apply secure defaults
     */
    private function applySecureDefaults(): void
    {
        if (!$this->config['secure_defaults']) {
            return;
        }

        // Disable unnecessary PHP features
        if ($this->config['disable_unnecessary_features']) {
            ini_set('allow_url_fopen', '0');
            ini_set('allow_url_include', '0');
            ini_set('enable_dl', '0');
            ini_set('expose_php', '0');
            ini_set('display_errors', $this->config['debug_mode'] ? '1' : '0');
            ini_set('display_startup_errors', $this->config['debug_mode'] ? '1' : '0');
            ini_set('log_errors', '1');
            ini_set('html_errors', '0');
        }

        // Session security
        ini_set('session.cookie_httponly', '1');
        ini_set('session.cookie_secure', '1');
        ini_set('session.cookie_samesite', 'Strict');
        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');

        $this->logger->info('Secure defaults applied', [
            'debug_mode' => $this->config['debug_mode'],
            'environment' => $this->config['environment']
        ]);
    }

    /**
     * Validate security configuration
     */
    public function validateConfiguration(ServerRequestInterface $request): array
    {
        $violations = [];
        $this->stats['configuration_checks']++;

        try {
            // Check admin interface access
            $adminViolation = $this->checkAdminAccess($request);
            if ($adminViolation) {
                $violations[] = $adminViolation;
                $this->stats['admin_access_attempts']++;
            }

            // Check sensitive file access
            $sensitiveFileViolation = $this->checkSensitiveFileAccess($request);
            if ($sensitiveFileViolation) {
                $violations[] = $sensitiveFileViolation;
                $this->stats['sensitive_file_access_attempts']++;
            }

            // Check for information disclosure
            $infoDisclosureViolation = $this->checkInformationDisclosure($request);
            if ($infoDisclosureViolation) {
                $violations[] = $infoDisclosureViolation;
            }

            // Check for debug information exposure
            $debugViolation = $this->checkDebugExposure($request);
            if ($debugViolation) {
                $violations[] = $debugViolation;
            }

            if (!empty($violations)) {
                $this->stats['configuration_violations']++;
                
                $this->logger->warning('Security configuration violations detected', [
                    'violations' => $violations,
                    'ip' => $this->getClientIp($request),
                    'uri' => $request->getUri()->getPath()
                ]);
            }

            return $violations;

        } catch (\Throwable $e) {
            $this->logger->error('Configuration validation error', [
                'error' => $e->getMessage(),
                'trace' => $e->getTraceAsString()
            ]);
            return ['Configuration validation failed'];
        }
    }

    /**
     * Check admin interface access
     */
    private function checkAdminAccess(ServerRequestInterface $request): ?string
    {
        if (!$this->config['admin_interface_protection']) {
            return null;
        }

        $path = $request->getUri()->getPath();
        
        foreach ($this->config['admin_paths'] as $adminPath) {
            if (str_starts_with($path, $adminPath)) {
                // Check if user has admin authentication
                $user = $request->getAttribute('user');
                if (!$user || !in_array('admin', $user['roles'] ?? [])) {
                    return "Unauthorized access to admin interface: {$path}";
                }

                // Additional security checks for admin access
                $ip = $this->getClientIp($request);
                if (!$this->isAdminIpAllowed($ip)) {
                    return "Admin access from unauthorized IP: {$ip}";
                }
            }
        }

        return null;
    }

    /**
     * Check sensitive file access
     */
    private function checkSensitiveFileAccess(ServerRequestInterface $request): ?string
    {
        $path = $request->getUri()->getPath();
        
        foreach ($this->config['sensitive_files'] as $sensitiveFile) {
            if (str_contains($path, $sensitiveFile)) {
                return "Attempted access to sensitive file: {$sensitiveFile}";
            }
        }

        // Check for common sensitive patterns
        $sensitivePatterns = [
            '/\.git/',
            '/\.svn/',
            '/\.env',
            '/config\.php',
            '/database\.php',
            '/backup/',
            '/logs?/',
            '/\.htaccess',
            '/\.htpasswd',
            '/composer\.(json|lock)',
            '/package(-lock)?\.json',
            '/yarn\.lock'
        ];

        foreach ($sensitivePatterns as $pattern) {
            if (preg_match($pattern, $path)) {
                return "Attempted access to sensitive resource: {$path}";
            }
        }

        return null;
    }

    /**
     * Check for information disclosure
     */
    private function checkInformationDisclosure(ServerRequestInterface $request): ?string
    {
        // Check for phpinfo disclosure
        $queryParams = $request->getQueryParams();
        if (isset($queryParams['phpinfo']) || isset($queryParams['info'])) {
            return 'Attempted phpinfo() disclosure';
        }

        // Check for server status disclosure
        $path = $request->getUri()->getPath();
        $statusPaths = ['/server-status', '/server-info', '/status', '/info'];
        
        foreach ($statusPaths as $statusPath) {
            if ($path === $statusPath) {
                return "Attempted server status disclosure: {$path}";
            }
        }

        return null;
    }

    /**
     * Check for debug information exposure
     */
    private function checkDebugExposure(ServerRequestInterface $request): ?string
    {
        if ($this->config['environment'] === 'production' && $this->config['debug_mode']) {
            return 'Debug mode is enabled in production environment';
        }

        // Check for debug parameters
        $queryParams = $request->getQueryParams();
        $debugParams = ['debug', 'trace', 'verbose', 'dev'];
        
        foreach ($debugParams as $param) {
            if (isset($queryParams[$param])) {
                return "Debug parameter detected: {$param}";
            }
        }

        return null;
    }

    /**
     * Apply security headers to response
     */
    public function applySecureHeaders(ResponseInterface $response, ServerRequestInterface $request): ResponseInterface
    {
        if (!$this->config['secure_headers']) {
            return $response;
        }

        foreach ($this->securityHeaders as $header => $value) {
            if ($value !== null && $value !== '') {
                $response = $response->withHeader($header, $value);
                $this->stats['security_headers_applied']++;
            }
        }

        // Remove sensitive headers
        $response = $response->withoutHeader('X-Powered-By');
        
        if (!$this->config['expose_server_version']) {
            $response = $response->withoutHeader('Server');
        }

        return $response;
    }

    /**
     * Handle errors securely
     */
    public function handleError(\Throwable $error, ServerRequestInterface $request): array
    {
        $this->stats['error_exposures_prevented']++;

        // In production, don't expose error details
        if ($this->config['environment'] === 'production' && $this->config['error_handling_secure']) {
            $this->logger->error('Application error', [
                'error' => $error->getMessage(),
                'file' => $error->getFile(),
                'line' => $error->getLine(),
                'trace' => $error->getTraceAsString(),
                'request_uri' => $request->getUri()->getPath(),
                'ip' => $this->getClientIp($request)
            ]);

            return [
                'error' => 'An internal error occurred',
                'code' => 500,
                'details' => null
            ];
        }

        // In development, provide full error details
        return [
            'error' => $error->getMessage(),
            'code' => $error->getCode(),
            'file' => $error->getFile(),
            'line' => $error->getLine(),
            'trace' => $error->getTrace()
        ];
    }

    /**
     * Check if IP is allowed for admin access
     */
    private function isAdminIpAllowed(string $ip): bool
    {
        // In production, implement IP whitelist for admin access
        $allowedIps = [
            '127.0.0.1',
            '::1',
            // Add your admin IPs here
        ];

        if ($this->config['environment'] === 'production') {
            return in_array($ip, $allowedIps);
        }

        // In development, allow all IPs
        return true;
    }

    /**
     * Get client IP address
     */
    private function getClientIp(ServerRequestInterface $request): string
    {
        $headers = ['X-Forwarded-For', 'X-Real-IP', 'X-Client-IP'];
        
        foreach ($headers as $header) {
            $ip = $request->getHeaderLine($header);
            if ($ip !== '') {
                return explode(',', $ip)[0];
            }
        }
        
        return $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
    }

    /**
     * Get environment information for monitoring
     */
    public function getEnvironmentInfo(): array
    {
        return [
            'environment' => $this->config['environment'],
            'debug_mode' => $this->config['debug_mode'],
            'php_version' => PHP_VERSION,
            'server_software' => $_SERVER['SERVER_SOFTWARE'] ?? 'Unknown',
            'expose_php' => ini_get('expose_php'),
            'display_errors' => ini_get('display_errors'),
            'log_errors' => ini_get('log_errors'),
            'allow_url_fopen' => ini_get('allow_url_fopen'),
            'allow_url_include' => ini_get('allow_url_include')
        ];
    }

    /**
     * Validate current configuration security
     */
    public function validateCurrentSecurity(): array
    {
        $issues = [];

        // Check PHP configuration
        if (ini_get('expose_php')) {
            $issues[] = 'PHP version exposure is enabled';
        }

        if (ini_get('display_errors') && $this->config['environment'] === 'production') {
            $issues[] = 'Error display is enabled in production';
        }

        if (ini_get('allow_url_fopen')) {
            $issues[] = 'allow_url_fopen is enabled (security risk)';
        }

        if (ini_get('allow_url_include')) {
            $issues[] = 'allow_url_include is enabled (high security risk)';
        }

        // Check session configuration
        if (!ini_get('session.cookie_httponly')) {
            $issues[] = 'Session cookies are not HTTP-only';
        }

        if (!ini_get('session.cookie_secure')) {
            $issues[] = 'Session cookies are not secure';
        }

        return $issues;
    }

    /**
     * Get health status
     */
    public function getHealth(): array
    {
        return [
            'status' => 'active',
            'environment' => $this->config['environment'],
            'secure_defaults' => $this->config['secure_defaults'],
            'security_headers' => $this->config['secure_headers'],
            'admin_protection' => $this->config['admin_interface_protection'],
            'debug_mode' => $this->config['debug_mode'],
            'configuration_issues' => count($this->validateCurrentSecurity())
        ];
    }

    /**
     * Get statistics
     */
    public function getStats(): array
    {
        return $this->stats;
    }

    /**
     * Perform security audit
     */
    public function performAudit(): array
    {
        $audit = [
            'total_checks' => 0,
            'passed_checks' => 0,
            'issues' => []
        ];

        // Check if secure defaults are enabled
        $audit['total_checks']++;
        if ($this->config['secure_defaults']) {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'Secure defaults are not enabled';
        }

        // Check if security headers are enabled
        $audit['total_checks']++;
        if ($this->config['secure_headers']) {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'Security headers are not enabled';
        }

        // Check if debug mode is appropriate for environment
        $audit['total_checks']++;
        if ($this->config['environment'] === 'production' && !$this->config['debug_mode']) {
            $audit['passed_checks']++;
        } elseif ($this->config['environment'] !== 'production') {
            $audit['passed_checks']++; // Debug mode is OK in non-production
        } else {
            $audit['issues'][] = 'Debug mode is enabled in production';
        }

        // Check if admin interface protection is enabled
        $audit['total_checks']++;
        if ($this->config['admin_interface_protection']) {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'Admin interface protection is disabled';
        }

        // Add current configuration issues
        $configIssues = $this->validateCurrentSecurity();
        foreach ($configIssues as $issue) {
            $audit['total_checks']++;
            $audit['issues'][] = $issue;
        }

        return $audit;
    }
}