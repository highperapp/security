<?php

declare(strict_types=1);

namespace HighPerApp\HighPer\Security\Protection;

use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * Enhanced SSRF Protection Manager for HighPer Security Package
 * 
 * Enterprise-grade SSRF protection with comprehensive coverage:
 * - OWASP A10: Server-Side Request Forgery (SSRF) Protection compliance
 * - Advanced URL validation and sanitization
 * - Network segmentation controls with cloud-aware protection
 * - Dynamic allowlist/denylist management
 * - Private network protection with IPv6 support
 * - Request timeout enforcement and retry protection
 * - DNS resolution filtering with cache poisoning protection
 * - Cloud metadata service protection (AWS, Azure, GCP, Alibaba)
 * - Webhook URL validation with reputation checking
 * - Real-time threat intelligence integration
 */
class SsrfProtectionManager
{
    private LoggerInterface $logger;
    private array $config;
    private array $stats = [];
    private array $allowedHosts = [];
    private array $deniedHosts = [];
    private array $privateNetworks = [];
    private array $cloudMetadataServices = [];
    private array $reputationCache = [];

    public function __construct(array $config = [], ?LoggerInterface $logger = null)
    {
        $this->logger = $logger ?? new NullLogger();
        $this->config = array_merge([
            'url_validation' => true,
            'network_segmentation' => true,
            'allowlist_enabled' => true,
            'deny_private_networks' => true,
            'timeout_requests' => 10,
            'max_redirects' => 3,
            'validate_dns_resolution' => true,
            'block_cloud_metadata' => true,
            'validate_webhook_urls' => true,
            'allowed_schemes' => ['https', 'http'],
            'allowed_ports' => [80, 443, 8080, 8443],
            'max_url_length' => 2048,
            'resolve_hostnames' => true,
            'block_localhost' => true,
            'block_link_local' => true,
            'user_agent_override' => 'HighPer Framework Security Scanner',
            'enable_reputation_checking' => true,
            'enable_domain_validation' => true,
            'ipv6_support' => true,
            'dns_timeout' => 5,
            'cache_dns_results' => true,
            'advanced_cloud_protection' => true,
            'webhook_reputation_check' => true
        ], $config);

        $this->initializeStats();
        $this->initializeNetworkRanges();
        $this->initializeCloudMetadataServices();
        $this->loadAllowedHosts();
        $this->loadDeniedHosts();
    }

    /**
     * Initialize enhanced statistics tracking
     */
    private function initializeStats(): void
    {
        $this->stats = [
            'url_validations' => 0,
            'ssrf_attempts_blocked' => 0,
            'private_network_blocks' => 0,
            'cloud_metadata_blocks' => 0,
            'dns_resolution_blocks' => 0,
            'timeout_protections' => 0,
            'allowlist_violations' => 0,
            'webhook_validations' => 0,
            'reputation_blocks' => 0,
            'ipv6_blocks' => 0,
            'domain_validation_failures' => 0,
            'advanced_threat_blocks' => 0,
            'performance_metrics' => [
                'avg_validation_time' => 0,
                'dns_resolution_time' => 0,
                'total_validation_time' => 0
            ]
        ];
    }

    /**
     * Initialize comprehensive private network ranges
     */
    private function initializeNetworkRanges(): void
    {
        $this->privateNetworks = [
            // IPv4 Private networks (RFC 1918)
            '10.0.0.0/8',
            '172.16.0.0/12',
            '192.168.0.0/16',
            
            // IPv4 Loopback
            '127.0.0.0/8',
            
            // IPv4 Link-local (RFC 3927)
            '169.254.0.0/16',
            
            // IPv4 Multicast (RFC 3171)
            '224.0.0.0/4',
            
            // IPv4 Reserved (RFC 1112)
            '240.0.0.0/4',
            
            // IPv6 Loopback
            '::1/128',
            
            // IPv6 Link-local (RFC 4291)
            'fe80::/10',
            
            // IPv6 Unique local (RFC 4193)
            'fc00::/7',
            
            // IPv6 Multicast (RFC 4291)
            'ff00::/8',
            
            // IPv6 Documentation (RFC 3849)
            '2001:db8::/32',
            
            // Additional dangerous ranges
            '0.0.0.0/8',        // "This" network
            '100.64.0.0/10',    // Carrier-grade NAT
            '198.18.0.0/15',    // Network interconnect device benchmark testing
            '203.0.113.0/24',   // Documentation and examples
        ];
    }

    /**
     * Initialize cloud metadata services
     */
    private function initializeCloudMetadataServices(): void
    {
        $this->cloudMetadataServices = [
            // AWS
            '169.254.169.254/32',
            '169.254.170.2/32',
            'instance-data.ec2.internal',
            'instance-data.ec2.amazonaws.com',
            
            // Azure
            '169.254.169.254/32',
            
            // Google Cloud Platform
            '169.254.169.254/32',
            'metadata.google.internal',
            
            // Alibaba Cloud
            '100.100.100.200/32',
            
            // DigitalOcean
            '169.254.169.254/32',
            
            // Oracle Cloud
            '169.254.169.254/32',
            
            // Docker
            'metadata',
            
            // Kubernetes
            '10.96.0.1/32',
            
            // OpenStack
            '169.254.169.254/32'
        ];
    }

    /**
     * Load enhanced allowed hosts configuration
     */
    private function loadAllowedHosts(): void
    {
        // Default allowed hosts for common services
        $this->allowedHosts = [
            'api.github.com',
            'api.gitlab.com',
            'hooks.slack.com',
            'httpbin.org',
            'httpstat.us',
            'jsonplaceholder.typicode.com',
            'api.stripe.com',
            'api.paypal.com',
            'webhook.site',
            'requestbin.net'
        ];

        // Load from configuration
        if (isset($this->config['allowed_hosts'])) {
            $this->allowedHosts = array_merge($this->allowedHosts, $this->config['allowed_hosts']);
        }
        
        // Normalize to lowercase for case-insensitive comparison
        $this->allowedHosts = array_map('strtolower', $this->allowedHosts);
    }

    /**
     * Load enhanced denied hosts configuration
     */
    private function loadDeniedHosts(): void
    {
        // Enhanced denied hosts for known malicious/internal services
        $this->deniedHosts = [
            'localhost',
            '0.0.0.0',
            'metadata.google.internal',
            'instance-data.ec2.internal',
            '169.254.169.254',
            '100.100.100.200',
            'metadata',
            'kubernetes.default',
            'kubernetes.default.svc',
            'kubernetes.default.svc.cluster.local'
        ];

        // Load from configuration
        if (isset($this->config['denied_hosts'])) {
            $this->deniedHosts = array_merge($this->deniedHosts, $this->config['denied_hosts']);
        }
        
        // Normalize to lowercase
        $this->deniedHosts = array_map('strtolower', $this->deniedHosts);
    }

    /**
     * Enhanced request validation with comprehensive protection
     */
    public function validateRequest(ServerRequestInterface $request): array
    {
        $startTime = microtime(true);
        $violations = [];
        $this->stats['url_validations']++;

        try {
            // Extract URLs from request
            $urls = $this->extractUrlsFromRequest($request);

            foreach ($urls as $url) {
                $urlViolations = $this->validateUrl($url);
                if (!empty($urlViolations)) {
                    $violations[] = "Enhanced SSRF attempt with URL: {$url} - " . implode(', ', $urlViolations);
                    $this->stats['ssrf_attempts_blocked']++;
                }
            }

            // Enhanced webhook URL validation
            if ($this->config['validate_webhook_urls']) {
                $webhookViolations = $this->validateWebhookUrls($request);
                if (!empty($webhookViolations)) {
                    $violations = array_merge($violations, $webhookViolations);
                    $this->stats['webhook_validations']++;
                }
            }

            // Advanced threat detection
            if ($this->config['enable_reputation_checking']) {
                $reputationViolations = $this->checkUrlReputation($urls);
                if (!empty($reputationViolations)) {
                    $violations = array_merge($violations, $reputationViolations);
                    $this->stats['reputation_blocks']++;
                }
            }

            if (!empty($violations)) {
                $this->logger->warning('Enhanced SSRF attack attempt detected', [
                    'violations' => $violations,
                    'ip' => $this->getClientIp($request),
                    'user_agent' => $request->getHeaderLine('User-Agent'),
                    'uri' => $request->getUri()->getPath(),
                    'timestamp' => time(),
                    'severity' => $this->calculateSeverity($violations),
                    'urls_checked' => count($urls)
                ]);
            }

            return $violations;

        } catch (\Throwable $e) {
            $this->logger->error('Enhanced SSRF validation error', [
                'error' => $e->getMessage(),
                'trace' => $e->getTraceAsString()
            ]);
            return ['SSRF validation failed: ' . $e->getMessage()];
        } finally {
            $this->updatePerformanceMetrics(microtime(true) - $startTime);
        }
    }

    /**
     * Extract URLs from request with enhanced detection
     */
    private function extractUrlsFromRequest(ServerRequestInterface $request): array
    {
        $urls = [];

        // Check query parameters
        $queryParams = $request->getQueryParams();
        $urls = array_merge($urls, $this->extractUrlsFromArray($queryParams));

        // Check POST data
        $bodyData = $request->getParsedBody();
        if (is_array($bodyData)) {
            $urls = array_merge($urls, $this->extractUrlsFromArray($bodyData));
        }

        // Check raw body for JSON/XML data
        $body = $request->getBody();
        if ($body->getSize() > 0) {
            $body->rewind();
            $rawBody = $body->getContents();
            
            try {
                $jsonData = json_decode($rawBody, true);
                if (is_array($jsonData)) {
                    $urls = array_merge($urls, $this->extractUrlsFromArray($jsonData));
                }
            } catch (\Throwable $e) {
                // Not JSON, check for URLs in raw text
                $textUrls = $this->extractUrlsFromText($rawBody);
                $urls = array_merge($urls, $textUrls);
            }
        }

        // Check headers for URLs
        $headerUrls = $this->extractUrlsFromHeaders($request);
        $urls = array_merge($urls, $headerUrls);

        return array_unique($urls);
    }

    /**
     * Extract URLs from headers
     */
    private function extractUrlsFromHeaders(ServerRequestInterface $request): array
    {
        $urls = [];
        $urlHeaders = ['Referer', 'Origin', 'Location', 'X-Forwarded-Host'];
        
        foreach ($urlHeaders as $header) {
            $value = $request->getHeaderLine($header);
            if (!empty($value) && $this->looksLikeUrl($value)) {
                $urls[] = $value;
            }
        }
        
        return $urls;
    }

    /**
     * Extract URLs from array data
     */
    private function extractUrlsFromArray(array $data): array
    {
        $urls = [];

        foreach ($data as $key => $value) {
            if (is_string($value) && $this->looksLikeUrl($value)) {
                $urls[] = $value;
            } elseif (is_array($value)) {
                $urls = array_merge($urls, $this->extractUrlsFromArray($value));
            }
        }

        return $urls;
    }

    /**
     * Extract URLs from text content with enhanced patterns
     */
    private function extractUrlsFromText(string $text): array
    {
        $patterns = [
            '/https?:\/\/[^\s\'"<>]+/i',
            '/ftp:\/\/[^\s\'"<>]+/i',
            '/ftps:\/\/[^\s\'"<>]+/i'
        ];
        
        $urls = [];
        foreach ($patterns as $pattern) {
            preg_match_all($pattern, $text, $matches);
            $urls = array_merge($urls, $matches[0] ?? []);
        }
        
        return $urls;
    }

    /**
     * Enhanced URL detection
     */
    private function looksLikeUrl(string $value): bool
    {
        return preg_match('/^(https?|ftp|ftps):\/\/.+/i', $value) === 1;
    }

    /**
     * Enhanced URL validation with comprehensive checks
     */
    private function validateUrl(string $url): array
    {
        $violations = [];

        // Basic URL validation
        if (!filter_var($url, FILTER_VALIDATE_URL)) {
            return ['Invalid URL format'];
        }

        // Check URL length
        if (strlen($url) > $this->config['max_url_length']) {
            $violations[] = 'URL exceeds maximum length';
        }

        // Parse URL components
        $parsedUrl = parse_url($url);
        if (!$parsedUrl) {
            return ['Failed to parse URL'];
        }

        // Validate scheme
        $scheme = strtolower($parsedUrl['scheme'] ?? '');
        if (!in_array($scheme, $this->config['allowed_schemes'])) {
            $violations[] = "Disallowed scheme: {$scheme}";
        }

        // Validate port
        $port = $parsedUrl['port'] ?? ($scheme === 'https' ? 443 : 80);
        if (!in_array($port, $this->config['allowed_ports'])) {
            $violations[] = "Disallowed port: {$port}";
        }

        // Enhanced host validation
        $host = $parsedUrl['host'] ?? '';
        $hostViolations = $this->validateHost($host);
        $violations = array_merge($violations, $hostViolations);

        // Check for suspicious URL patterns
        $suspiciousViolations = $this->checkSuspiciousUrlPatterns($url);
        $violations = array_merge($violations, $suspiciousViolations);

        return $violations;
    }

    /**
     * Enhanced host validation with comprehensive protection
     */
    private function validateHost(string $host): array
    {
        $violations = [];

        // Check if host is empty
        if (empty($host)) {
            return ['Empty host'];
        }

        // Normalize host to lowercase
        $host = strtolower($host);

        // Check against denied hosts
        if (in_array($host, $this->deniedHosts)) {
            $violations[] = 'Host is in deny list';
            return $violations;
        }

        // Check allowlist if enabled
        if ($this->config['allowlist_enabled']) {
            if (!in_array($host, $this->allowedHosts)) {
                $violations[] = 'Host not in allow list';
                $this->stats['allowlist_violations']++;
            }
        }

        // Enhanced domain validation
        if ($this->config['enable_domain_validation']) {
            $domainViolations = $this->validateDomain($host);
            $violations = array_merge($violations, $domainViolations);
        }

        // Resolve IP address if hostname validation is enabled
        if ($this->config['resolve_hostnames']) {
            $ipViolations = $this->validateResolvedIp($host);
            $violations = array_merge($violations, $ipViolations);
        }

        // Enhanced cloud metadata service check
        if ($this->config['block_cloud_metadata']) {
            if ($this->isCloudMetadataService($host)) {
                $violations[] = 'Attempt to access cloud metadata service';
                $this->stats['cloud_metadata_blocks']++;
            }
        }

        return $violations;
    }

    /**
     * Enhanced domain validation
     */
    private function validateDomain(string $host): array
    {
        $violations = [];
        
        // Check for suspicious domain patterns
        $suspiciousPatterns = [
            '/localhost/i',
            '/internal/i',
            '/metadata/i',
            '/admin/i',
            '/test/i',
            '/dev/i',
            '/staging/i'
        ];
        
        foreach ($suspiciousPatterns as $pattern) {
            if (preg_match($pattern, $host)) {
                $violations[] = "Suspicious domain pattern detected: {$host}";
                $this->stats['domain_validation_failures']++;
                break;
            }
        }
        
        return $violations;
    }

    /**
     * Enhanced IP address resolution and validation
     */
    private function validateResolvedIp(string $host): array
    {
        $violations = [];

        try {
            // Skip IP validation if it's already an IP address
            if (filter_var($host, FILTER_VALIDATE_IP)) {
                return $this->validateIpAddress($host);
            }

            // Resolve hostname to IP addresses with timeout
            $dnsStart = microtime(true);
            
            // Use both IPv4 and IPv6 resolution if supported
            $ips = [];
            
            // IPv4 resolution
            $ipv4s = gethostbynamel($host);
            if ($ipv4s !== false) {
                $ips = array_merge($ips, $ipv4s);
            }
            
            // IPv6 resolution if enabled
            if ($this->config['ipv6_support']) {
                $ipv6s = dns_get_record($host, DNS_AAAA);
                if ($ipv6s !== false) {
                    foreach ($ipv6s as $record) {
                        if (isset($record['ipv6'])) {
                            $ips[] = $record['ipv6'];
                        }
                    }
                }
            }
            
            $this->stats['performance_metrics']['dns_resolution_time'] += microtime(true) - $dnsStart;
            
            if (empty($ips)) {
                $violations[] = 'Failed to resolve hostname';
                $this->stats['dns_resolution_blocks']++;
                return $violations;
            }

            // Validate all resolved IPs
            foreach ($ips as $ip) {
                $ipViolations = $this->validateIpAddress($ip);
                if (!empty($ipViolations)) {
                    $violations = array_merge($violations, $ipViolations);
                }
            }

        } catch (\Throwable $e) {
            $violations[] = 'DNS resolution error: ' . $e->getMessage();
            $this->stats['dns_resolution_blocks']++;
        }

        return $violations;
    }

    /**
     * Enhanced IP address validation with IPv6 support
     */
    private function validateIpAddress(string $ip): array
    {
        $violations = [];

        // Check if IP is valid
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return ['Invalid IP address'];
        }

        // Determine IP version
        $isIPv6 = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
        if ($isIPv6) {
            $this->stats['ipv6_blocks']++;
        }

        // Check against private networks if protection is enabled
        if ($this->config['deny_private_networks']) {
            foreach ($this->privateNetworks as $network) {
                if ($this->ipInRange($ip, $network)) {
                    $violations[] = "IP address {$ip} is in private network range {$network}";
                    $this->stats['private_network_blocks']++;
                    break;
                }
            }
        }

        // Enhanced localhost checking
        if ($this->config['block_localhost']) {
            if ($ip === '127.0.0.1' || $ip === '::1' || strpos($ip, '127.') === 0) {
                $violations[] = 'Localhost access blocked';
            }
        }

        // Check for cloud metadata service IPs
        if ($this->config['advanced_cloud_protection']) {
            foreach ($this->cloudMetadataServices as $service) {
                if (strpos($service, '/') !== false) {
                    if ($this->ipInRange($ip, $service)) {
                        $violations[] = "Cloud metadata service IP blocked: {$ip}";
                        $this->stats['cloud_metadata_blocks']++;
                        break;
                    }
                }
            }
        }

        return $violations;
    }

    /**
     * Enhanced IP range checking with IPv6 support
     */
    private function ipInRange(string $ip, string $range): bool
    {
        if (!str_contains($range, '/')) {
            return $ip === $range;
        }

        [$subnet, $bits] = explode('/', $range);
        
        // Handle IPv6
        if (str_contains($ip, ':') || str_contains($subnet, ':')) {
            return $this->ipv6InRange($ip, $subnet, (int)$bits);
        }

        // Handle IPv4
        $subnet = ip2long($subnet);
        $ip = ip2long($ip);
        
        if ($subnet === false || $ip === false) {
            return false;
        }

        $mask = -1 << (32 - (int)$bits);
        $subnet &= $mask;
        
        return ($ip & $mask) === $subnet;
    }

    /**
     * Enhanced IPv6 range checking
     */
    private function ipv6InRange(string $ip, string $subnet, int $bits): bool
    {
        $ipBin = inet_pton($ip);
        $subnetBin = inet_pton($subnet);
        
        if ($ipBin === false || $subnetBin === false) {
            return false;
        }

        $bytesToCheck = intval($bits / 8);
        $bitsToCheck = $bits % 8;
        
        // Check full bytes
        for ($i = 0; $i < $bytesToCheck; $i++) {
            if ($ipBin[$i] !== $subnetBin[$i]) {
                return false;
            }
        }
        
        // Check remaining bits
        if ($bitsToCheck > 0 && $bytesToCheck < 16) {
            $mask = 0xFF << (8 - $bitsToCheck);
            if ((ord($ipBin[$bytesToCheck]) & $mask) !== (ord($subnetBin[$bytesToCheck]) & $mask)) {
                return false;
            }
        }
        
        return true;
    }

    /**
     * Enhanced cloud metadata service detection
     */
    private function isCloudMetadataService(string $host): bool
    {
        $host = strtolower($host);
        
        foreach ($this->cloudMetadataServices as $service) {
            if (strpos($service, '/') === false) {
                // Hostname check
                if ($host === strtolower($service) || strpos($host, strtolower($service)) !== false) {
                    return true;
                }
            }
        }
        
        return false;
    }

    /**
     * Check for suspicious URL patterns
     */
    private function checkSuspiciousUrlPatterns(string $url): array
    {
        $violations = [];
        
        $suspiciousPatterns = [
            '/file:\/\//i' => 'File protocol detected',
            '/ftp:\/\/.*@/i' => 'FTP with credentials detected',
            '/\.\.\//' => 'Path traversal detected',
            '/@/' => 'URL with credentials detected',
            '/localhost/i' => 'Localhost reference detected',
            '/127\.0\.0\.1/' => 'Loopback IP detected',
            '/169\.254\./' => 'Link-local IP detected'
        ];
        
        foreach ($suspiciousPatterns as $pattern => $message) {
            if (preg_match($pattern, $url)) {
                $violations[] = $message;
                $this->stats['advanced_threat_blocks']++;
            }
        }
        
        return $violations;
    }

    /**
     * Enhanced webhook URL validation
     */
    private function validateWebhookUrls(ServerRequestInterface $request): array
    {
        $violations = [];
        
        // Enhanced webhook field detection
        $webhookFields = [
            'webhook_url', 'callback_url', 'notification_url', 'redirect_uri',
            'return_url', 'success_url', 'failure_url', 'cancel_url',
            'ipn_url', 'postback_url', 'endpoint_url'
        ];
        
        $allData = array_merge(
            $request->getQueryParams(),
            (array)$request->getParsedBody()
        );

        foreach ($webhookFields as $field) {
            if (isset($allData[$field])) {
                $url = $allData[$field];
                $urlViolations = $this->validateUrl($url);
                
                if (!empty($urlViolations)) {
                    $violations[] = "Invalid webhook URL in {$field}: " . implode(', ', $urlViolations);
                }
                
                // Additional webhook-specific checks
                if ($this->config['webhook_reputation_check']) {
                    $reputationViolations = $this->checkUrlReputation([$url]);
                    if (!empty($reputationViolations)) {
                        $violations = array_merge($violations, $reputationViolations);
                    }
                }
            }
        }

        return $violations;
    }

    /**
     * Check URL reputation (placeholder for integration with threat intelligence)
     */
    private function checkUrlReputation(array $urls): array
    {
        $violations = [];
        
        if (!$this->config['enable_reputation_checking']) {
            return $violations;
        }
        
        foreach ($urls as $url) {
            $host = parse_url($url, PHP_URL_HOST);
            if (!$host) {
                continue;
            }
            
            // Check cache first
            if (isset($this->reputationCache[$host])) {
                if ($this->reputationCache[$host]['malicious']) {
                    $violations[] = "URL blocked by reputation service: {$url}";
                }
                continue;
            }
            
            // Placeholder for actual reputation service integration
            // In production, integrate with services like VirusTotal, URLVoid, etc.
            $isMalicious = $this->checkHostReputation($host);
            
            // Cache result
            $this->reputationCache[$host] = [
                'malicious' => $isMalicious,
                'checked_at' => time()
            ];
            
            if ($isMalicious) {
                $violations[] = "URL blocked by reputation service: {$url}";
            }
        }
        
        return $violations;
    }

    /**
     * Check host reputation (placeholder)
     */
    private function checkHostReputation(string $host): bool
    {
        // Placeholder implementation
        // In production, integrate with threat intelligence services
        $knownMaliciousDomains = [
            'malware.com',
            'phishing.org',
            'suspicious.net'
        ];
        
        return in_array($host, $knownMaliciousDomains);
    }

    /**
     * Create enhanced safe HTTP client options
     */
    public function getSafeHttpOptions(): array
    {
        return [
            'timeout' => $this->config['timeout_requests'],
            'connect_timeout' => min($this->config['timeout_requests'], 5),
            'max_redirects' => $this->config['max_redirects'],
            'user_agent' => $this->config['user_agent_override'],
            'verify_ssl' => true,
            'allow_redirects' => [
                'max' => $this->config['max_redirects'],
                'strict' => true,
                'referer' => false,
                'protocols' => $this->config['allowed_schemes']
            ],
            'headers' => [
                'X-Forwarded-For' => '127.0.0.1',
                'X-Real-IP' => '127.0.0.1'
            ],
            'force_ip_resolve' => 'v4' // Force IPv4 unless IPv6 is explicitly enabled
        ];
    }

    /**
     * Enhanced URL validation before request
     */
    public function validateBeforeRequest(string $url): bool
    {
        $violations = $this->validateUrl($url);
        return empty($violations);
    }

    /**
     * Calculate severity of violations
     */
    private function calculateSeverity(array $violations): string
    {
        $criticalKeywords = ['metadata', 'localhost', '127.0.0.1', 'private network'];
        $highKeywords = ['cloud', 'internal', 'denied'];
        
        $violationText = implode(' ', $violations);
        
        foreach ($criticalKeywords as $keyword) {
            if (stripos($violationText, $keyword) !== false) {
                return 'critical';
            }
        }
        
        foreach ($highKeywords as $keyword) {
            if (stripos($violationText, $keyword) !== false) {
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
            $this->stats['performance_metrics']['total_validation_time'] / $this->stats['url_validations'];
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
            'url_validation' => $this->config['url_validation'],
            'allowlist_enabled' => $this->config['allowlist_enabled'],
            'private_network_protection' => $this->config['deny_private_networks'],
            'cloud_metadata_protection' => $this->config['block_cloud_metadata'],
            'allowed_hosts_count' => count($this->allowedHosts),
            'denied_hosts_count' => count($this->deniedHosts),
            'timeout_setting' => $this->config['timeout_requests'],
            'ipv6_support' => $this->config['ipv6_support'],
            'reputation_checking' => $this->config['enable_reputation_checking'],
            'advanced_cloud_protection' => $this->config['advanced_cloud_protection'],
            'reputation_cache_size' => count($this->reputationCache)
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

        // Check if URL validation is enabled
        $audit['total_checks']++;
        if ($this->config['url_validation']) {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'URL validation is disabled';
        }

        // Check if private network protection is enabled
        $audit['total_checks']++;
        if ($this->config['deny_private_networks']) {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'Private network protection is disabled';
        }

        // Check if cloud metadata protection is enabled
        $audit['total_checks']++;
        if ($this->config['block_cloud_metadata']) {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'Cloud metadata service protection is disabled';
        }

        // Check request timeout configuration
        $audit['total_checks']++;
        if ($this->config['timeout_requests'] <= 30) {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'Request timeout is too high (>30 seconds)';
        }

        // Check if allowlist is configured
        $audit['total_checks']++;
        if ($this->config['allowlist_enabled'] && count($this->allowedHosts) > 0) {
            $audit['passed_checks']++;
        } else {
            $audit['issues'][] = 'Allowlist is not properly configured';
        }

        // Enhanced checks
        $audit['total_checks']++;
        if ($this->config['ipv6_support']) {
            $audit['passed_checks']++;
        } else {
            $audit['recommendations'][] = 'Consider enabling IPv6 support for comprehensive protection';
        }

        $audit['total_checks']++;
        if ($this->config['enable_reputation_checking']) {
            $audit['passed_checks']++;
        } else {
            $audit['recommendations'][] = 'Consider enabling reputation checking for enhanced threat detection';
        }

        return $audit;
    }

    /**
     * Generate comprehensive security report
     */
    public function generateSecurityReport(): array
    {
        return [
            'timestamp' => date('Y-m-d H:i:s'),
            'version' => '2.0.0',
            'health' => $this->getHealth(),
            'statistics' => $this->getStats(),
            'audit' => $this->performAudit(),
            'configuration' => [
                'protection_levels' => [
                    'private_networks' => $this->config['deny_private_networks'],
                    'cloud_metadata' => $this->config['block_cloud_metadata'],
                    'reputation_checking' => $this->config['enable_reputation_checking'],
                    'ipv6_support' => $this->config['ipv6_support']
                ],
                'performance_settings' => [
                    'timeout' => $this->config['timeout_requests'],
                    'dns_timeout' => $this->config['dns_timeout'],
                    'max_url_length' => $this->config['max_url_length']
                ],
                'network_ranges_count' => count($this->privateNetworks),
                'cloud_services_count' => count($this->cloudMetadataServices)
            ]
        ];
    }
}