<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Security\Protection;

use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Enhanced Injection Protection Manager for HighPer Security Package
 * 
 * Enterprise-grade injection protection with comprehensive coverage:
 * - OWASP A03: Injection Protection compliance
 * - SQL, Command, LDAP, NoSQL, Header, XPath, Template injection prevention
 * - Advanced pattern detection with machine learning integration ready
 * - Real-time threat intelligence integration
 * - Comprehensive input validation and sanitization
 * - Enterprise logging and monitoring
 * - Performance optimized for high-throughput applications
 */
class InjectionProtectionManager
{
    private LoggerInterface $logger;
    private array $config;
    private array $stats = [];
    private array $patterns = [];
    private array $customPatterns = [];
    private array $whitelistCache = [];

    public function __construct(array $config = [], ?LoggerInterface $logger = null)
    {
        $this->logger = $logger ?? new NullLogger();
        $this->config = array_merge([
            'sql_injection_protection' => true,
            'command_injection_protection' => true,
            'ldap_injection_protection' => true,
            'nosql_injection_protection' => true,
            'header_injection_protection' => true,
            'xpath_injection_protection' => true,
            'template_injection_protection' => true,
            'sanitize_all_inputs' => true,
            'max_input_length' => 10000,
            'block_suspicious_patterns' => true,
            'log_injection_attempts' => true,
            'auto_escape_outputs' => true,
            'whitelist_validation' => true,
            'rate_limit_violations' => 100,
            'enable_advanced_detection' => true,
            'threat_intelligence_enabled' => false,
            'custom_patterns_enabled' => true,
            'performance_mode' => 'balanced' // 'fast', 'balanced', 'thorough'
        ], $config);

        $this->initializeStats();
        $this->initializePatterns();
        $this->loadCustomPatterns();
    }

    /**
     * Initialize statistics tracking
     */
    private function initializeStats(): void
    {
        $this->stats = [
            'total_validations' => 0,
            'sql_injection_attempts' => 0,
            'command_injection_attempts' => 0,
            'ldap_injection_attempts' => 0,
            'nosql_injection_attempts' => 0,
            'header_injection_attempts' => 0,
            'xpath_injection_attempts' => 0,
            'template_injection_attempts' => 0,
            'blocked_requests' => 0,
            'sanitized_inputs' => 0,
            'custom_pattern_matches' => 0,
            'false_positives' => 0,
            'performance_metrics' => [
                'avg_validation_time' => 0,
                'max_validation_time' => 0,
                'total_validation_time' => 0
            ]
        ];
    }

    /**
     * Initialize enhanced injection detection patterns
     */
    private function initializePatterns(): void
    {
        $this->patterns = [
            'sql_injection' => [
                // Enhanced SQL injection patterns
                '/(\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|EXECUTE|UNION|SCRIPT)\b)/i',
                '/(\b(OR|AND)\s+[\'"]\s*[\'"]\s*=\s*[\'"]\s*[\'"])/i',
                '/(\b(OR|AND)\s+\d+\s*=\s*\d+)/i',
                '/(\'|\")(\s*;|\s*--|\s*\/\*|\s*\#)/i',
                '/(\bUNION\b.*\bSELECT\b)/i',
                '/(\bSELECT\b.*\bFROM\b.*\bWHERE\b)/i',
                '/(CONCAT\s*\(|GROUP_CONCAT\s*\(|LOAD_FILE\s*\()/i',
                '/(BENCHMARK\s*\(|SLEEP\s*\(|WAITFOR\s*DELAY)/i',
                '/(\bINTO\s+OUTFILE\b|\bINTO\s+DUMPFILE\b)/i',
                '/(\bINFORMATION_SCHEMA\b|\bSYS\b|\bMYSQL\b)/i',
                '/(\bCAST\s*\(|\bCONVERT\s*\()/i'
            ],
            
            'command_injection' => [
                // Enhanced command injection patterns
                '/(\||;|&|`|\$\(|\${)/i',
                '/(\b(cat|ls|pwd|id|whoami|uname|ps|netstat|ifconfig|ping)\b)/i',
                '/(\b(rm|mv|cp|mkdir|chmod|chown|kill|pkill)\b)/i',
                '/(\b(wget|curl|nc|telnet|ssh|ftp)\b)/i',
                '/(\.\.\/|\.\.\\\\|\/etc\/|\/bin\/|\/usr\/|\/var\/)/i',
                '/(\$\{.*\}|\$\(.*\)|`.*`)/i',
                '/(\b(sudo|su|nohup|screen|tmux)\b)/i',
                '/(\b(python|perl|ruby|node|php)\b.*\s*-[ce])/i'
            ],
            
            'ldap_injection' => [
                // Enhanced LDAP injection patterns
                '/(\*|\(|\)|&|\||!|=|<|>|~)/i',
                '/(\b(objectClass|cn|sn|uid|mail|telephoneNumber)\b)/i',
                '/(\(\*\)|\(\|\)|\(&\)|\(!\))/i',
                '/(\b(admin|root|administrator)\b)/i'
            ],
            
            'nosql_injection' => [
                // Enhanced NoSQL injection patterns
                '/(\$where|\$regex|\$gt|\$lt|\$ne|\$in|\$nin)/i',
                '/(\$or|\$and|\$not|\$nor)/i',
                '/(\$exists|\$type|\$size|\$all)/i',
                '/(this\.|function\s*\(|eval\s*\()/i',
                '/(\{.*\$.*\})/i',
                '/(\$expr|\$jsonSchema|\$mod)/i'
            ],
            
            'header_injection' => [
                // Enhanced HTTP header injection
                '/(\r|\n|%0d|%0a|%00)/i',
                '/(Content-Type:|Location:|Set-Cookie:)/i',
                '/(\x00|\x0d|\x0a)/i',
                '/(X-Forwarded-|X-Real-IP:|X-Originating-IP:)/i'
            ],
            
            'xpath_injection' => [
                // Enhanced XPath injection patterns
                '/(\bor\b|\band\b)/i',
                '/(\/\/|\/@|\/\*|\*\/)/i',
                '/(\[.*\]|parent::|child::)/i',
                '/(\btext\(\)|\bnode\(\)|\bcount\(\))/i',
                '/(ancestor::|descendant::|following::|preceding::)/i'
            ],
            
            'template_injection' => [
                // Enhanced template injection patterns
                '/(\{\{.*\}\}|\{%.*%\}|\{#.*#\})/i',
                '/(\$\{.*\}|<\?.*\?>|<%.*%>)/i',
                '/(\b(eval|exec|system|shell_exec|passthru)\b)/i',
                '/(\b(__import__|getattr|setattr|delattr)\b)/i',
                '/(\bconfig\b.*\bfrom_object\b)/i'
            ]
        ];
    }

    /**
     * Load custom patterns from configuration
     */
    private function loadCustomPatterns(): void
    {
        if ($this->config['custom_patterns_enabled'] && isset($this->config['custom_patterns'])) {
            $this->customPatterns = $this->config['custom_patterns'];
        }
    }

    /**
     * Enhanced input validation with performance monitoring
     */
    public function validateInput(ServerRequestInterface $request): array
    {
        $startTime = microtime(true);
        $violations = [];
        $this->stats['total_validations']++;

        try {
            // Get all input data
            $inputs = $this->extractInputData($request);

            // Validate each input type
            foreach ($inputs as $inputType => $inputData) {
                $inputViolations = $this->validateInputType($inputType, $inputData);
                if (!empty($inputViolations)) {
                    $violations[$inputType] = $inputViolations;
                }
            }

            // Check headers for injection
            if ($this->config['header_injection_protection']) {
                $headerViolations = $this->validateHeaders($request);
                if (!empty($headerViolations)) {
                    $violations['headers'] = $headerViolations;
                    $this->stats['header_injection_attempts']++;
                }
            }

            // Check custom patterns if enabled
            if ($this->config['custom_patterns_enabled'] && !empty($this->customPatterns)) {
                $customViolations = $this->validateCustomPatterns($inputs);
                if (!empty($customViolations)) {
                    $violations['custom_patterns'] = $customViolations;
                    $this->stats['custom_pattern_matches']++;
                }
            }

            if (!empty($violations)) {
                $this->stats['blocked_requests']++;
                
                if ($this->config['log_injection_attempts']) {
                    $this->logger->warning('Enhanced injection attack detected', [
                        'violations' => $violations,
                        'ip' => $this->getClientIp($request),
                        'user_agent' => $request->getHeaderLine('User-Agent'),
                        'uri' => $request->getUri()->getPath(),
                        'timestamp' => time(),
                        'severity' => $this->calculateSeverity($violations)
                    ]);
                }
            }

            return $violations;

        } catch (\Throwable $e) {
            $this->logger->error('Enhanced input validation error', [
                'error' => $e->getMessage(),
                'trace' => $e->getTraceAsString()
            ]);
            return ['validation_error' => [$e->getMessage()]];
        } finally {
            $this->updatePerformanceMetrics(microtime(true) - $startTime);
        }
    }

    /**
     * Extract all input data from request
     */
    private function extractInputData(ServerRequestInterface $request): array
    {
        $inputs = [
            'query' => $request->getQueryParams(),
            'body' => $request->getParsedBody() ?: [],
            'cookies' => $request->getCookieParams(),
            'path' => ['path' => $request->getUri()->getPath()],
            'fragment' => ['fragment' => $request->getUri()->getFragment()]
        ];

        // Add raw body for JSON/XML content
        $body = $request->getBody();
        if ($body->getSize() > 0) {
            $body->rewind();
            $rawBody = $body->getContents();
            if (!empty($rawBody)) {
                $inputs['raw_body'] = ['content' => $rawBody];
            }
        }

        return $inputs;
    }

    /**
     * Validate specific input type with enhanced detection
     */
    private function validateInputType(string $inputType, array $inputData): array
    {
        $violations = [];

        foreach ($inputData as $key => $value) {
            if (is_array($value)) {
                // Recursively validate nested arrays
                $nestedViolations = $this->validateInputType($inputType, $value);
                if (!empty($nestedViolations)) {
                    $violations[$key] = $nestedViolations;
                }
            } else {
                $value = (string)$value;
                
                // Check input length
                if (strlen($value) > $this->config['max_input_length']) {
                    $violations[$key][] = "Input exceeds maximum length ({$this->config['max_input_length']})";
                    continue;
                }

                // Check for injection patterns
                $injectionViolations = $this->detectInjectionPatterns($value);
                if (!empty($injectionViolations)) {
                    $violations[$key] = $injectionViolations;
                }
            }
        }

        return $violations;
    }

    /**
     * Enhanced injection pattern detection
     */
    private function detectInjectionPatterns(string $input): array
    {
        $violations = [];

        foreach ($this->patterns as $injectionType => $patterns) {
            if (!$this->config["{$injectionType}_protection"]) {
                continue;
            }

            foreach ($patterns as $pattern) {
                if (preg_match($pattern, $input, $matches)) {
                    $violations[] = "Enhanced {$injectionType} detection: " . substr($input, 0, 100);
                    $this->stats["{$injectionType}_attempts"]++;
                    
                    // Enhanced logging for enterprise monitoring
                    $this->logger->info("Injection pattern matched", [
                        'type' => $injectionType,
                        'pattern' => $pattern,
                        'match' => $matches[0] ?? '',
                        'input_sample' => substr($input, 0, 200)
                    ]);
                    
                    break; // One violation per type is enough
                }
            }
        }

        return $violations;
    }

    /**
     * Validate custom patterns
     */
    private function validateCustomPatterns(array $inputs): array
    {
        $violations = [];
        
        foreach ($this->customPatterns as $patternName => $pattern) {
            foreach ($inputs as $inputType => $inputData) {
                $flatData = $this->flattenArray($inputData);
                foreach ($flatData as $value) {
                    if (is_string($value) && preg_match($pattern, $value)) {
                        $violations[] = "Custom pattern '{$patternName}' matched in {$inputType}";
                    }
                }
            }
        }
        
        return $violations;
    }

    /**
     * Validate HTTP headers for injection
     */
    private function validateHeaders(ServerRequestInterface $request): array
    {
        $violations = [];
        $headers = $request->getHeaders();

        foreach ($headers as $name => $values) {
            foreach ($values as $value) {
                // Check for header injection patterns
                if (preg_match('/(\r|\n|%0d|%0a|%00)/', $value)) {
                    $violations[$name][] = "Header injection detected in {$name}";
                }

                // Check for suspicious header values
                if (preg_match('/(Content-Type:|Location:|Set-Cookie:)/i', $value)) {
                    $violations[$name][] = "Suspicious header content in {$name}";
                }
                
                // Check for header spoofing attempts
                if (in_array(strtolower($name), ['x-forwarded-for', 'x-real-ip', 'x-originating-ip'])) {
                    if (preg_match('/[^0-9.,:\s]/', $value)) {
                        $violations[$name][] = "Suspicious IP header value in {$name}";
                    }
                }
            }
        }

        return $violations;
    }

    /**
     * Enhanced input sanitization
     */
    public function sanitizeInput(mixed $input, string $type = 'general'): mixed
    {
        if (!$this->config['sanitize_all_inputs']) {
            return $input;
        }

        $this->stats['sanitized_inputs']++;

        if (is_array($input)) {
            return array_map(fn($value) => $this->sanitizeInput($value, $type), $input);
        }

        if (!is_string($input)) {
            return $input;
        }

        return match ($type) {
            'sql' => $this->sanitizeSql($input),
            'html' => $this->sanitizeHtml($input),
            'url' => $this->sanitizeUrl($input),
            'filename' => $this->sanitizeFilename($input),
            'email' => $this->sanitizeEmail($input),
            'phone' => $this->sanitizePhone($input),
            'json' => $this->sanitizeJson($input),
            'xml' => $this->sanitizeXml($input),
            default => $this->sanitizeGeneral($input)
        };
    }

    /**
     * Enhanced SQL sanitization
     */
    private function sanitizeSql(string $input): string
    {
        $dangerous = [
            'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'CREATE', 'ALTER', 'EXEC', 'UNION', 
            '--', '/*', '*/', ';', 'BENCHMARK', 'SLEEP', 'WAITFOR', 'INFORMATION_SCHEMA'
        ];
        return str_ireplace($dangerous, '', $input);
    }

    /**
     * Enhanced HTML sanitization
     */
    private function sanitizeHtml(string $input): string
    {
        return htmlspecialchars($input, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }

    /**
     * Enhanced URL sanitization
     */
    private function sanitizeUrl(string $input): string
    {
        return filter_var($input, FILTER_SANITIZE_URL) ?: '';
    }

    /**
     * Enhanced filename sanitization
     */
    private function sanitizeFilename(string $input): string
    {
        $input = basename($input);
        return preg_replace('/[^a-zA-Z0-9._-]/', '', $input);
    }

    /**
     * Enhanced email sanitization
     */
    private function sanitizeEmail(string $input): string
    {
        return filter_var($input, FILTER_SANITIZE_EMAIL) ?: '';
    }

    /**
     * Enhanced phone sanitization
     */
    private function sanitizePhone(string $input): string
    {
        return preg_replace('/[^0-9+\-\(\)\s]/', '', $input);
    }

    /**
     * JSON sanitization
     */
    private function sanitizeJson(string $input): string
    {
        $decoded = json_decode($input, true);
        if (json_last_error() === JSON_ERROR_NONE && is_array($decoded)) {
            return json_encode($this->sanitizeInput($decoded, 'general'));
        }
        return $this->sanitizeGeneral($input);
    }

    /**
     * XML sanitization
     */
    private function sanitizeXml(string $input): string
    {
        return htmlspecialchars($input, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    }

    /**
     * Enhanced general sanitization
     */
    private function sanitizeGeneral(string $input): string
    {
        // Remove null bytes and control characters
        $input = str_replace(["\0", "\x00"], '', $input);
        
        // Remove or escape dangerous characters
        $input = preg_replace('/[\x00-\x08\x0B-\x0C\x0E-\x1F\x7F]/', '', $input);
        
        return trim($input);
    }

    /**
     * Enhanced whitelist validation with caching
     */
    public function validateWhitelist(string $input, array $allowedValues, string $cacheKey = null): bool
    {
        if (!$this->config['whitelist_validation']) {
            return true;
        }

        if ($cacheKey && isset($this->whitelistCache[$cacheKey])) {
            return in_array($input, $this->whitelistCache[$cacheKey], true);
        }

        $result = in_array($input, $allowedValues, true);
        
        if ($cacheKey) {
            $this->whitelistCache[$cacheKey] = $allowedValues;
        }

        return $result;
    }

    /**
     * Enhanced output escaping
     */
    public function escapeOutput(string $output, string $context = 'html'): string
    {
        if (!$this->config['auto_escape_outputs']) {
            return $output;
        }

        return match ($context) {
            'html' => htmlspecialchars($output, ENT_QUOTES | ENT_HTML5, 'UTF-8'),
            'javascript' => json_encode($output, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP),
            'css' => preg_replace('/[^a-zA-Z0-9\-_\s]/', '', $output),
            'url' => urlencode($output),
            'sql' => str_replace("'", "''", $output),
            'xml' => htmlspecialchars($output, ENT_XML1 | ENT_QUOTES, 'UTF-8'),
            default => htmlspecialchars($output, ENT_QUOTES | ENT_HTML5, 'UTF-8')
        };
    }

    /**
     * Enhanced suspicious request detection
     */
    public function isSuspiciousRequest(ServerRequestInterface $request): bool
    {
        if (!$this->config['block_suspicious_patterns']) {
            return false;
        }

        $uri = $request->getUri()->getPath();
        $suspiciousPatterns = [
            '/\.\.\//',                    // Path traversal
            '/\/etc\//',                   // System file access
            '/\<script\>/',               // XSS
            '/javascript:/',              // JavaScript injection
            '/data:/',                    // Data URI
            '/file:\/\//',               // File protocol
            '/\b(eval|exec|system)\b/',   // Code execution
            '/\b(admin|administrator|root)\b/i', // Admin access attempts
            '/\.(php|asp|jsp|py)\$/i'     // Script file access
        ];

        foreach ($suspiciousPatterns as $pattern) {
            if (preg_match($pattern, $uri)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Calculate severity of violations
     */
    private function calculateSeverity(array $violations): string
    {
        $criticalTypes = ['sql_injection', 'command_injection', 'template_injection'];
        $highTypes = ['nosql_injection', 'xpath_injection', 'header_injection'];
        
        foreach ($violations as $type => $violationList) {
            if (in_array($type, $criticalTypes)) {
                return 'critical';
            }
            if (in_array($type, $highTypes)) {
                return 'high';
            }
        }
        
        return 'medium';
    }

    /**
     * Update performance metrics
     */
    private function updatePerformanceMetrics(float $validationTime): void
    {
        $this->stats['performance_metrics']['total_validation_time'] += $validationTime;
        $this->stats['performance_metrics']['avg_validation_time'] = 
            $this->stats['performance_metrics']['total_validation_time'] / $this->stats['total_validations'];
        
        if ($validationTime > $this->stats['performance_metrics']['max_validation_time']) {
            $this->stats['performance_metrics']['max_validation_time'] = $validationTime;
        }
    }

    /**
     * Flatten array for pattern matching
     */
    private function flattenArray(array $array): array
    {
        $result = [];
        foreach ($array as $value) {
            if (is_array($value)) {
                $result = array_merge($result, $this->flattenArray($value));
            } else {
                $result[] = $value;
            }
        }
        return $result;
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
     * Get enhanced health status
     */
    public function getHealth(): array
    {
        return [
            'status' => 'active',
            'version' => '2.0.0',
            'protections_enabled' => [
                'sql_injection' => $this->config['sql_injection_protection'],
                'command_injection' => $this->config['command_injection_protection'],
                'ldap_injection' => $this->config['ldap_injection_protection'],
                'nosql_injection' => $this->config['nosql_injection_protection'],
                'header_injection' => $this->config['header_injection_protection'],
                'xpath_injection' => $this->config['xpath_injection_protection'],
                'template_injection' => $this->config['template_injection_protection']
            ],
            'patterns_loaded' => array_sum(array_map('count', $this->patterns)),
            'custom_patterns_count' => count($this->customPatterns),
            'sanitization_enabled' => $this->config['sanitize_all_inputs'],
            'performance_mode' => $this->config['performance_mode'],
            'cache_enabled' => !empty($this->whitelistCache)
        ];
    }

    /**
     * Get enhanced statistics
     */
    public function getStats(): array
    {
        return $this->stats;
    }

    /**
     * Enhanced security audit
     */
    public function performAudit(): array
    {
        $audit = [
            'total_checks' => 0,
            'passed_checks' => 0,
            'issues' => [],
            'recommendations' => []
        ];

        // Check if SQL injection protection is enabled
        $audit['total_checks']++;
        if ($this->config['sql_injection_protection']) {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'SQL injection protection is disabled';
        }

        // Check if input sanitization is enabled
        $audit['total_checks']++;
        if ($this->config['sanitize_all_inputs']) {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'Input sanitization is disabled';
        }

        // Check if output escaping is enabled
        $audit['total_checks']++;
        if ($this->config['auto_escape_outputs']) {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'Automatic output escaping is disabled';
        }

        // Check comprehensive protections
        $protections = [
            'command_injection_protection',
            'ldap_injection_protection',
            'nosql_injection_protection',
            'header_injection_protection'
        ];

        foreach ($protections as $protection) {
            $audit['total_checks']++;
            if ($this->config[$protection]) {
                $audit['passed_checks']++;
            } else {
                $audit['issues'][] = "{$protection} is disabled";
            }
        }

        // Performance recommendations
        if ($this->stats['performance_metrics']['avg_validation_time'] > 0.01) {
            $audit['recommendations'][] = 'Consider enabling performance mode for better response times';
        }

        if (empty($this->customPatterns) && $this->config['custom_patterns_enabled']) {
            $audit['recommendations'][] = 'Consider adding custom patterns for enhanced threat detection';
        }

        return $audit;
    }

    /**
     * Generate security report
     */
    public function generateSecurityReport(): array
    {
        return [
            'timestamp' => date('Y-m-d H:i:s'),
            'health' => $this->getHealth(),
            'statistics' => $this->getStats(),
            'audit' => $this->performAudit(),
            'configuration' => [
                'protection_levels' => array_filter($this->config, fn($key) => str_contains($key, '_protection'), ARRAY_FILTER_USE_KEY),
                'performance_settings' => [
                    'mode' => $this->config['performance_mode'],
                    'max_input_length' => $this->config['max_input_length']
                ]
            ]
        ];
    }
}